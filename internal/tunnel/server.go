package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"frp-lite/internal/config"
	"frp-lite/internal/proto"
)

const (
	poolWaitTimeout    = 5 * time.Second
	closeTimeout       = 5 * time.Second
	controlIdleTimeout = 90 * time.Second
	registerLineReason = 200
	authFailThreshold  = 5
	authBlockDuration  = 5 * time.Minute
	authMaxEntries     = 65536
)

type controlSession struct {
	clientID   string
	conn       net.Conn
	pool       *Pool
	tcpKeys    []string
	udpKeys    []string
	httpHosts  []string
	httpsHosts []string
}

// authEntry 记录单个来源的连续认证失败次数与封禁截止时间。
type authEntry struct {
	fails       int
	blockedTill time.Time
}

// authLimiter 按连接来源限制连续认证失败的速率，防止 token 暴力猜测。
type authLimiter struct {
	mu      sync.Mutex
	entries map[string]*authEntry
}

func newAuthLimiter() *authLimiter {
	return &authLimiter{entries: make(map[string]*authEntry)}
}

func (l *authLimiter) allowed(remote string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[remote]
	if e == nil {
		return true
	}
	return time.Now().After(e.blockedTill)
}

func (l *authLimiter) noteSuccess(remote string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, remote)
}

func (l *authLimiter) noteFail(remote string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[remote]
	if e == nil {
		if len(l.entries) >= authMaxEntries {
			l.evictExpiredLocked()
			if len(l.entries) >= authMaxEntries {
				return
			}
		}
		e = &authEntry{}
		l.entries[remote] = e
	}
	if time.Now().Before(e.blockedTill) {
		return
	}
	e.fails++
	if e.fails >= authFailThreshold {
		e.blockedTill = time.Now().Add(authBlockDuration)
		e.fails = 0
	}
}

func (l *authLimiter) evictExpiredLocked() {
	now := time.Now()
	for remote, e := range l.entries {
		if now.After(e.blockedTill) {
			delete(l.entries, remote)
		}
	}
}

type Server struct {
	cfg    *config.ServerConfig
	logger *slog.Logger

	mu      sync.Mutex
	started bool
	closed  bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	registry *Registry
	tracker  *connTracker
	authLim  *authLimiter
	connLim  *connLimiter

	tunnelLn   net.Listener
	tunnelAddr string
	httpAddr   string
	httpsAddr  string
	httpSrv    *http.Server
	httpsLn    net.Listener

	routesMu     sync.RWMutex
	tcpListeners map[string]*tcpListener
	udpListeners map[string]*udpListener
	httpRoutes   map[string]*httpRoute
	httpsRoutes  map[string]*httpsRoute
	sessions     map[string]*controlSession

	closeOnce sync.Once
}

func NewServer(cfg *config.ServerConfig, logger *slog.Logger) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("nil server config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	maxConns := cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = config.DefaultMaxConnections
	}
	return &Server{
		cfg:          cfg,
		logger:       logger,
		registry:     NewRegistry(cfg.Clients),
		tracker:      newConnTracker(),
		authLim:      newAuthLimiter(),
		connLim:      newConnLimiter(int64(maxConns)),
		tcpListeners: make(map[string]*tcpListener),
		udpListeners: make(map[string]*udpListener),
		httpRoutes:   make(map[string]*httpRoute),
		httpsRoutes:  make(map[string]*httpsRoute),
		sessions:     make(map[string]*controlSession),
	}, nil
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("server closed")
	}
	if s.started {
		return errors.New("server already started")
	}

	tunnelLn, err := net.Listen("tcp", s.cfg.TunnelAddr)
	if err != nil {
		return fmt.Errorf("listen tunnel_addr %s: %w", s.cfg.TunnelAddr, err)
	}

	var httpLn net.Listener
	if s.cfg.HTTPAddr != "" {
		httpLn, err = net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			_ = tunnelLn.Close()
			return fmt.Errorf("listen http_addr %s: %w", s.cfg.HTTPAddr, err)
		}
	}

	var httpsLn net.Listener
	if s.cfg.HTTPSAddr != "" {
		httpsLn, err = net.Listen("tcp", s.cfg.HTTPSAddr)
		if err != nil {
			_ = tunnelLn.Close()
			if httpLn != nil {
				_ = httpLn.Close()
			}
			return fmt.Errorf("listen https_addr %s: %w", s.cfg.HTTPSAddr, err)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.started = true
	s.ctx = runCtx
	s.cancel = cancel
	s.tunnelLn = tunnelLn
	s.tunnelAddr = tunnelLn.Addr().String()
	s.httpsLn = httpsLn
	s.httpsAddr = ""
	s.httpAddr = ""
	s.httpSrv = nil

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.serveTunnel()
	}()

	if httpLn != nil {
		s.httpAddr = httpLn.Addr().String()
		s.httpSrv = &http.Server{
			Handler:           s.httpHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
		}
		srv := s.httpSrv
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("http server stopped", "err", err)
			}
		}()
	}

	if httpsLn != nil {
		s.httpsAddr = httpsLn.Addr().String()
		ln := httpsLn
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveHTTPS(ln)
		}()
	}

	s.logger.Info("tunnel listener started", "addr", s.tunnelAddr)
	if s.httpAddr != "" {
		s.logger.Info("http listener started", "addr", s.httpAddr)
	}
	if s.httpsAddr != "" {
		s.logger.Info("https sni listener started", "addr", s.httpsAddr)
	}

	go func() {
		<-runCtx.Done()
		s.closeInternal()
	}()
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.closeInternal()
	return nil
}

func (s *Server) closeInternal() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cancel := s.cancel
		tunnelLn := s.tunnelLn
		httpsLn := s.httpsLn
		httpSrv := s.httpSrv

		s.routesMu.Lock()
		tcpListeners := make([]*tcpListener, 0, len(s.tcpListeners))
		for _, tl := range s.tcpListeners {
			tcpListeners = append(tcpListeners, tl)
		}
		udpListeners := make([]*udpListener, 0, len(s.udpListeners))
		for _, ul := range s.udpListeners {
			udpListeners = append(udpListeners, ul)
		}
		httpRoutes := make([]*httpRoute, 0, len(s.httpRoutes))
		for _, route := range s.httpRoutes {
			httpRoutes = append(httpRoutes, route)
		}
		sessions := make([]*controlSession, 0, len(s.sessions))
		for _, sess := range s.sessions {
			sessions = append(sessions, sess)
		}
		clear(s.tcpListeners)
		clear(s.udpListeners)
		clear(s.httpRoutes)
		clear(s.httpsRoutes)
		clear(s.sessions)
		s.routesMu.Unlock()
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if tunnelLn != nil {
			_ = tunnelLn.Close()
		}
		if httpsLn != nil {
			_ = httpsLn.Close()
		}
		for _, tl := range tcpListeners {
			_ = tl.ln.Close()
		}
		for _, ul := range udpListeners {
			ul.close()
		}
		if httpSrv != nil {
			ctx, cancelShutdown := context.WithTimeout(context.Background(), closeTimeout)
			_ = httpSrv.Shutdown(ctx)
			cancelShutdown()
			_ = httpSrv.Close()
		}
		for _, route := range httpRoutes {
			route.transport.CloseIdleConnections()
		}
		for _, sess := range sessions {
			if sess.conn != nil {
				_ = sess.conn.Close()
			}
		}
		s.tracker.closeAll()
		s.registry.Close()
		s.wg.Wait()
	})
}

func (s *Server) TunnelAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnelAddr
}

func (s *Server) HTTPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.httpAddr
}

func (s *Server) HTTPSAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.httpsAddr
}

func (s *Server) TCPAddr(listen string) string {
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	if tl, ok := s.tcpListeners[listen]; ok {
		return tl.addr
	}
	return ""
}

func (s *Server) UDPAddr(listen string) string {
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	if ul, ok := s.udpListeners[listen]; ok {
		return ul.addr
	}
	return ""
}

func (s *Server) IdleCount(clientID string) int {
	return s.registry.IdleCount(clientID)
}

// activateSession 注册或替换 client 会话。旧会话拥有的监听在所有新资源创建
// 成功之前不被销毁；与旧会话重叠的监听会先释放端口再重建，若后续创建失败则
// 用旧配置尽力恢复，保证注册失败不破坏存量路由。
func (s *Server) activateSession(spec config.ClientSpec, routes *config.Routes, conn net.Conn) (*controlSession, error) {
	if routes == nil {
		routes = &config.Routes{}
	}
	clientID := spec.ID

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.started {
		return nil, errors.New("server not ready")
	}
	if len(routes.HTTP) > 0 && s.cfg.HTTPAddr == "" {
		return nil, errors.New("http routes require http_addr")
	}
	if len(routes.HTTPS) > 0 && s.cfg.HTTPSAddr == "" {
		return nil, errors.New("https routes require https_addr")
	}
	if err := spec.ValidateRoutes(routes); err != nil {
		return nil, err
	}
	pool := s.registry.PoolByID(spec.ID)
	if pool == nil {
		return nil, fmt.Errorf("unknown client %q", spec.ID)
	}

	s.routesMu.Lock()
	defer s.routesMu.Unlock()

	old := s.sessions[clientID]
	var oldTCP, oldUDP, oldHTTP, oldHTTPS map[string]struct{}
	if old != nil {
		oldTCP = stringSet(old.tcpKeys)
		oldUDP = stringSet(old.udpKeys)
		oldHTTP = stringSet(old.httpHosts)
		oldHTTPS = stringSet(old.httpsHosts)
	}

	for _, r := range routes.TCP {
		if _, exists := s.tcpListeners[r.Listen]; exists && !hasKey(oldTCP, r.Listen) {
			return nil, fmt.Errorf("tcp listen %q already in use", r.Listen)
		}
	}
	for _, r := range routes.UDP {
		if _, exists := s.udpListeners[r.Listen]; exists && !hasKey(oldUDP, r.Listen) {
			return nil, fmt.Errorf("udp listen %q already in use", r.Listen)
		}
	}
	for _, r := range routes.HTTP {
		host := config.NormalizeHost(r.Host)
		if _, exists := s.httpRoutes[host]; exists && !hasKey(oldHTTP, host) {
			return nil, fmt.Errorf("http host %q already in use", host)
		}
	}
	for _, r := range routes.HTTPS {
		host := config.NormalizeHost(r.Host)
		if _, exists := s.httpsRoutes[host]; exists && !hasKey(oldHTTPS, host) {
			return nil, fmt.Errorf("https host %q already in use", host)
		}
	}

	var newTCP []*tcpListener
	var newTCPKeys []string
	var newUDP []*udpListener
	var newUDPKeys []string
	var newHTTPRoutes []*httpRoute
	newHTTP := make(map[string]*httpRoute, len(routes.HTTP))
	var newHTTPHosts []string
	newHTTPS := make(map[string]*httpsRoute, len(routes.HTTPS))
	var newHTTPSHosts []string

	type releasedTCP struct {
		key string
		tl  *tcpListener
	}
	type releasedUDP struct {
		key string
		ul  *udpListener
	}
	var releasedTCPs []releasedTCP
	var releasedUDPs []releasedUDP

	restore := func() {
		for _, r := range releasedTCPs {
			ln, err := net.Listen("tcp", r.tl.addr)
			if err != nil {
				s.logger.Error("failed to restore tcp listener", "listen", r.key, "err", err)
				continue
			}
			tl := newTCPListener(ln, r.tl.clientID, r.tl.pool, r.tl.target)
			s.tcpListeners[r.key] = tl
			s.wg.Add(1)
			go func(tl *tcpListener) {
				defer s.wg.Done()
				s.serveTCP(tl)
			}(tl)
			s.logger.Warn("restored tcp listener after failed re-register", "listen", r.key)
		}
		for _, r := range releasedUDPs {
			udpAddr, err := net.ResolveUDPAddr("udp", r.ul.addr)
			if err != nil {
				s.logger.Error("failed to restore udp listener", "listen", r.key, "err", err)
				continue
			}
			uc, err := net.ListenUDP("udp", udpAddr)
			if err != nil {
				s.logger.Error("failed to restore udp listener", "listen", r.key, "err", err)
				continue
			}
			ul := newUDPListener(uc, s, r.ul.clientID, r.ul.pool, r.ul.target)
			s.udpListeners[r.key] = ul
			s.wg.Add(1)
			go func(ul *udpListener) {
				defer s.wg.Done()
				s.serveUDP(ul)
			}(ul)
			s.logger.Warn("restored udp listener after failed re-register", "listen", r.key)
		}
	}

	rollback := func() {
		for _, tl := range newTCP {
			_ = tl.ln.Close()
		}
		for _, ul := range newUDP {
			ul.close()
		}
		for _, route := range newHTTPRoutes {
			route.transport.CloseIdleConnections()
		}
		restore()
	}

	for _, r := range routes.TCP {
		key := r.Listen
		if oldTL, ok := s.tcpListeners[key]; ok && hasKey(oldTCP, key) {
			_ = oldTL.ln.Close()
			delete(s.tcpListeners, key)
			releasedTCPs = append(releasedTCPs, releasedTCP{key: key, tl: oldTL})
		}
		ln, err := net.Listen("tcp", r.Listen)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("listen tcp %s: %w", r.Listen, err)
		}
		tl := newTCPListener(ln, clientID, pool, r.Target)
		newTCP = append(newTCP, tl)
		newTCPKeys = append(newTCPKeys, key)
	}
	for _, r := range routes.UDP {
		key := r.Listen
		if oldUL, ok := s.udpListeners[key]; ok && hasKey(oldUDP, key) {
			oldUL.close()
			delete(s.udpListeners, key)
			releasedUDPs = append(releasedUDPs, releasedUDP{key: key, ul: oldUL})
		}
		udpAddr, err := net.ResolveUDPAddr("udp", r.Listen)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("resolve udp %s: %w", r.Listen, err)
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("listen udp %s: %w", r.Listen, err)
		}
		ul := newUDPListener(udpConn, s, clientID, pool, r.Target)
		newUDP = append(newUDP, ul)
		newUDPKeys = append(newUDPKeys, key)
	}
	for _, r := range routes.HTTP {
		host := config.NormalizeHost(r.Host)
		route, err := s.buildHTTPRoute(clientID, pool, r)
		if err != nil {
			rollback()
			return nil, err
		}
		newHTTP[host] = route
		newHTTPRoutes = append(newHTTPRoutes, route)
		newHTTPHosts = append(newHTTPHosts, host)
	}
	for _, r := range routes.HTTPS {
		host := config.NormalizeHost(r.Host)
		newHTTPS[host] = &httpsRoute{clientID: clientID, pool: pool, target: r.Target}
		newHTTPSHosts = append(newHTTPSHosts, host)
	}

	if old != nil {
		newTCPSet := stringSet(newTCPKeys)
		newUDPSet := stringSet(newUDPKeys)
		newHTTPSet := stringSet(newHTTPHosts)
		newHTTPSSet := stringSet(newHTTPSHosts)
		for _, key := range old.tcpKeys {
			if hasKey(newTCPSet, key) {
				continue
			}
			if tl, ok := s.tcpListeners[key]; ok {
				delete(s.tcpListeners, key)
				_ = tl.ln.Close()
			}
		}
		for _, key := range old.udpKeys {
			if hasKey(newUDPSet, key) {
				continue
			}
			if ul, ok := s.udpListeners[key]; ok {
				delete(s.udpListeners, key)
				ul.close()
			}
		}
		for _, host := range old.httpHosts {
			if route, ok := s.httpRoutes[host]; ok {
				route.transport.CloseIdleConnections()
				if !hasKey(newHTTPSet, host) {
					delete(s.httpRoutes, host)
				}
			}
		}
		for _, host := range old.httpsHosts {
			if !hasKey(newHTTPSSet, host) {
				delete(s.httpsRoutes, host)
			}
		}
		if old.conn != nil {
			_ = old.conn.Close()
		}
	}

	sess := &controlSession{clientID: clientID, conn: conn, pool: pool}
	sess.tcpKeys = newTCPKeys
	sess.udpKeys = newUDPKeys
	sess.httpHosts = newHTTPHosts
	sess.httpsHosts = newHTTPSHosts

	for i, tl := range newTCP {
		s.tcpListeners[newTCPKeys[i]] = tl
		s.wg.Add(1)
		go func(tl *tcpListener) {
			defer s.wg.Done()
			s.serveTCP(tl)
		}(tl)
		s.logger.Info("tcp route registered", "client", clientID, "listen", tl.addr, "target", tl.target)
	}
	for i, ul := range newUDP {
		s.udpListeners[newUDPKeys[i]] = ul
		s.wg.Add(1)
		go func(ul *udpListener) {
			defer s.wg.Done()
			s.serveUDP(ul)
		}(ul)
		s.logger.Info("udp route registered", "client", clientID, "listen", ul.addr, "target", ul.target)
	}
	for host, route := range newHTTP {
		s.httpRoutes[host] = route
		s.logger.Info("http route registered", "client", clientID, "host", host, "target", route.target)
	}
	for host, route := range newHTTPS {
		s.httpsRoutes[host] = route
		s.logger.Info("https route registered", "client", clientID, "host", host, "target", route.target)
	}
	s.sessions[clientID] = sess
	return sess, nil
}

func (s *Server) detachSessionLocked(sess *controlSession) {
	if sess == nil {
		return
	}
	if cur := s.sessions[sess.clientID]; cur != sess {
		return
	}
	delete(s.sessions, sess.clientID)
	for _, key := range sess.tcpKeys {
		if tl, ok := s.tcpListeners[key]; ok {
			delete(s.tcpListeners, key)
			_ = tl.ln.Close()
		}
	}
	for _, key := range sess.udpKeys {
		if ul, ok := s.udpListeners[key]; ok {
			delete(s.udpListeners, key)
			ul.close()
		}
	}
	for _, host := range sess.httpHosts {
		if route, ok := s.httpRoutes[host]; ok {
			delete(s.httpRoutes, host)
			route.transport.CloseIdleConnections()
		}
	}
	for _, host := range sess.httpsHosts {
		delete(s.httpsRoutes, host)
	}
	if sess.conn != nil {
		_ = sess.conn.Close()
	}
}

func (s *Server) deactivateSession(sess *controlSession) {
	if sess == nil {
		return
	}
	s.mu.Lock()
	s.routesMu.Lock()
	wasActive := false
	if cur := s.sessions[sess.clientID]; cur == sess {
		wasActive = true
		s.detachSessionLocked(sess)
	}
	s.routesMu.Unlock()
	s.mu.Unlock()
	if wasActive && sess.pool != nil {
		sess.pool.Drain()
	}
	s.logger.Info("client session ended", "client", sess.clientID)
}

func stringSet(keys []string) map[string]struct{} {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		set[k] = struct{}{}
	}
	return set
}

func hasKey(set map[string]struct{}, key string) bool {
	if set == nil {
		return false
	}
	_, ok := set[key]
	return ok
}

func (s *Server) runContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Server) serveTunnel() {
	for {
		conn, err := s.tunnelLn.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("tunnel accept failed", "err", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleTunnelConn(conn)
		}()
	}
}

func connRemoteHost(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func (s *Server) handleTunnelConn(conn net.Conn) {
	remote := connRemoteHost(conn)
	if !s.authLim.allowed(remote) {
		_ = conn.Close()
		return
	}
	br := bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	line, err := proto.ReadLine(br)
	if err != nil {
		_ = conn.Close()
		return
	}

	if token, ok := proto.ParseToken(line); ok {
		spec, pool, ok := s.registry.Auth(token)
		if !ok {
			s.authLim.noteFail(remote)
			s.rejectUnauthorized(conn)
			return
		}
		s.authLim.noteSuccess(remote)
		if br.Buffered() > 0 {
			// 客户端在握手完成前发送了多余数据，拒绝入池。
			_ = conn.Close()
			return
		}
		if err := proto.WriteLine(conn, proto.OKLine); err != nil {
			_ = conn.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})
		if err := pool.Put(conn); err != nil {
			s.logger.Debug("tunnel connection not pooled", "client", spec.ID, "err", err)
		}
		return
	}

	token, ok := proto.ParseControl(line)
	if !ok {
		s.authLim.noteFail(remote)
		_ = proto.WriteLine(conn, proto.FormatErr("bad request"))
		_ = conn.Close()
		return
	}
	spec, _, ok := s.registry.Auth(token)
	if !ok {
		s.authLim.noteFail(remote)
		s.rejectUnauthorized(conn)
		return
	}
	s.authLim.noteSuccess(remote)
	if err := proto.WriteLine(conn, proto.OKLine); err != nil {
		_ = conn.Close()
		return
	}

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	regLine, err := proto.ReadLineLimited(br, proto.MaxRegisterBytes)
	if err != nil {
		_ = proto.WriteLine(conn, proto.FormatErr("bad register request"))
		_ = conn.Close()
		return
	}
	payload, ok := proto.ParseRegister(regLine)
	if !ok {
		_ = proto.WriteLine(conn, proto.FormatErr("bad register request"))
		_ = conn.Close()
		return
	}
	routes, err := config.ParseRoutes(payload)
	if err != nil {
		_ = proto.WriteLine(conn, proto.FormatErr(sanitizeReason(err)))
		_ = conn.Close()
		return
	}
	sess, err := s.activateSession(spec, routes, conn)
	if err != nil {
		s.logger.Warn("client register failed", "client", spec.ID, "err", err)
		_ = proto.WriteLine(conn, proto.FormatErr(sanitizeReason(err)))
		_ = conn.Close()
		return
	}
	if err := proto.WriteLine(conn, proto.OKLine); err != nil {
		s.deactivateSession(sess)
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	s.serveControl(conn, br, sess)
	s.deactivateSession(sess)
	_ = conn.Close()
}

func (s *Server) rejectUnauthorized(conn net.Conn) {
	_ = proto.WriteLine(conn, proto.FormatErr("unauthorized"))
	s.logger.Warn("tunnel auth failed", "remote", conn.RemoteAddr().String())
	_ = conn.Close()
}

func (s *Server) serveControl(conn net.Conn, br *bufio.Reader, sess *controlSession) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(controlIdleTimeout))
		line, err := proto.ReadLine(br)
		if err != nil {
			return
		}
		if line != proto.PingLine {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		if err := proto.WriteLine(conn, proto.OKLine); err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}
}

func sanitizeReason(err error) string {
	r := strings.ReplaceAll(err.Error(), "\r", " ")
	r = strings.ReplaceAll(r, "\n", " ")
	if len(r) > registerLineReason {
		r = r[:registerLineReason]
	}
	if r == "" {
		r = "error"
	}
	return r
}
