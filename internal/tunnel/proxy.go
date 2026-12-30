package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"frp-lite/internal/config"
	"frp-lite/internal/proto"
)

// connLimiter 限制同时服务的公网连接/请求数，防止慢速客户端耗尽隧道连接资源。
type connLimiter struct {
	max int64
	cur atomic.Int64
}

func newConnLimiter(max int64) *connLimiter {
	return &connLimiter{max: max}
}

func (l *connLimiter) acquire() bool {
	for {
		cur := l.cur.Load()
		if cur >= l.max {
			return false
		}
		if l.cur.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (l *connLimiter) release() {
	l.cur.Add(-1)
}

type connTracker struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[net.Conn]struct{})}
}

func (t *connTracker) add(conn net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.conns[conn] = struct{}{}
	return true
}

func (t *connTracker) remove(conn net.Conn) {
	t.mu.Lock()
	delete(t.conns, conn)
	t.mu.Unlock()
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	for conn := range t.conns {
		_ = conn.Close()
	}
	t.conns = nil
}

type trackedConn struct {
	net.Conn
	tracker   *connTracker
	closeOnce sync.Once
}

func newTrackedConn(conn net.Conn, tracker *connTracker) *trackedConn {
	return &trackedConn{Conn: conn, tracker: tracker}
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		c.tracker.remove(c.Conn)
	})
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// writerOnly 剥离 ReaderFrom，避免 io.Copy 走回 trackedConn 自身造成递归。
type writerOnly struct {
	io.Writer
}

// ReadFrom/WriteTo 透传给底层连接，让 io.Copy 在两端均为裸 TCP 时
// 仍能走 sendfile/splice 零拷贝路径。
func (c *trackedConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(writerOnly{c.Conn}, r)
}

func (c *trackedConn) WriteTo(w io.Writer) (int64, error) {
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, c.Conn)
}

type tcpListener struct {
	ln       net.Listener
	addr     string
	clientID string
	pool     *Pool
	target   string
}

func newTCPListener(ln net.Listener, clientID string, pool *Pool, target string) *tcpListener {
	return &tcpListener{
		ln:       ln,
		addr:     ln.Addr().String(),
		clientID: clientID,
		pool:     pool,
		target:   target,
	}
}

func (t *tcpListener) route() (string, *Pool, string) {
	return t.clientID, t.pool, t.target
}

func (s *Server) serveTCP(tl *tcpListener) {
	for {
		conn, err := tl.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("tcp accept failed", "listen", tl.addr, "err", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleTCP(conn, tl)
		}()
	}
}

// tunnelOpenAttempts 是池内连接写入 CONNECT 失败时的重试次数。
// 半死连接（对端已断但尚未感知）写入会立即失败，换下一条通常即可成功。
const tunnelOpenAttempts = 3

func (s *Server) handleTCP(public net.Conn, tl *tcpListener) {
	if !s.connLim.acquire() {
		s.logger.Warn("max connections reached, closing public connection", "remote", public.RemoteAddr().String())
		_ = public.Close()
		return
	}
	defer s.connLim.release()
	clientID, pool, target := tl.route()
	if !s.tracker.add(public) {
		_ = public.Close()
		return
	}
	defer s.tracker.remove(public)

	tunnelConn, err := s.openTunnel(s.runContext(), pool, clientID, "tcp", target)
	if err != nil {
		s.logger.Warn("no idle tunnel connection", "client", clientID, "target", target, "err", err)
		_ = public.Close()
		return
	}
	copyBidirectional(public, tunnelConn)
}

func (s *Server) openTunnel(ctx context.Context, pool *Pool, clientID, network, target string) (net.Conn, error) {
	if pool == nil {
		return nil, fmt.Errorf("client %s has no pool", clientID)
	}
	var lastErr error
	for attempt := 0; attempt < tunnelOpenAttempts; attempt++ {
		waitCtx, cancel := context.WithTimeout(ctx, poolWaitTimeout)
		raw, err := pool.Get(waitCtx)
		cancel()
		if err != nil {
			if lastErr == nil {
				lastErr = fmt.Errorf("get idle tunnel connection for client %s: %w", clientID, err)
			}
			return nil, lastErr
		}
		if !s.tracker.add(raw) {
			_ = raw.Close()
			return nil, errors.New("server is closing")
		}
		conn := newTrackedConn(raw, s.tracker)
		if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		if err := proto.WriteLine(conn, proto.FormatConnect(network, target)); err != nil {
			_ = conn.Close()
			lastErr = fmt.Errorf("send CONNECT %s to client %s: %w", network, clientID, err)
			continue
		}
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no usable tunnel connection")
	}
	return nil, lastErr
}

type httpRoute struct {
	target    string
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

func (s *Server) buildHTTPRoute(clientID string, pool *Pool, route config.HTTPRoute) (*httpRoute, error) {
	scheme, hostPort, err := config.ParseHTTPTarget(route.Target)
	if err != nil {
		return nil, fmt.Errorf("client %s http target %q: %w", clientID, route.Target, err)
	}
	target := route.Target
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: route.TLSInsecureSkipVerify,
	}
	if route.TLSServerName != "" {
		tlsConfig.ServerName = config.NormalizeHost(route.TLSServerName)
	}
	if route.TLSCAFile != "" {
		pemData, err := os.ReadFile(route.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("client %s http target %q: read tls_ca_file %q: %w", clientID, route.Target, route.TLSCAFile, err)
		}
		rootCAs := x509.NewCertPool()
		if !rootCAs.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("client %s http target %q: tls_ca_file %q contains no valid PEM certificates", clientID, route.Target, route.TLSCAFile)
		}
		tlsConfig.RootCAs = rootCAs
	}
	transport := &http.Transport{
		DialContext:     s.tunnelDialer(clientID, pool, hostPort),
		TLSClientConfig: tlsConfig,
		MaxIdleConns:    100,
		IdleConnTimeout: 90 * time.Second,
	}
	targetURL := &url.URL{Scheme: scheme, Host: hostPort}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		s.logger.Warn("http upstream error", "client", clientID, "target", target, "host", req.Host, "err", err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}
	return &httpRoute{
		target:    target,
		proxy:     proxy,
		transport: transport,
	}, nil
}

func (s *Server) httpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := config.NormalizeHost(r.Host)
		s.routesMu.RLock()
		route := s.httpRoutes[host]
		s.routesMu.RUnlock()
		if route == nil {
			http.Error(w, "unknown host", http.StatusNotFound)
			return
		}
		if !s.connLim.acquire() {
			http.Error(w, "too many connections", http.StatusServiceUnavailable)
			return
		}
		defer s.connLim.release()
		route.proxy.ServeHTTP(w, r)
	})
}

func (s *Server) tunnelDialer(clientID string, pool *Pool, target string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return s.openTunnel(ctx, pool, clientID, "tcp", target)
	}
}

type httpsRoute struct {
	clientID string
	pool     *Pool
	target   string
}

func (s *Server) serveHTTPS(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("https accept failed", "err", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleHTTPS(conn)
		}()
	}
}

func (s *Server) handleHTTPS(public net.Conn) {
	if !s.connLim.acquire() {
		s.logger.Warn("max connections reached, closing public connection", "remote", public.RemoteAddr().String())
		_ = public.Close()
		return
	}
	defer s.connLim.release()
	if !s.tracker.add(public) {
		_ = public.Close()
		return
	}
	defer s.tracker.remove(public)

	_ = public.SetDeadline(time.Now().Add(handshakeTimeout))
	sni, raw, err := readClientHello(public)
	if err != nil {
		s.logger.Debug("https client hello failed", "remote", public.RemoteAddr().String(), "err", err)
		_ = public.Close()
		return
	}
	_ = public.SetDeadline(time.Time{})

	host := config.NormalizeHost(sni)
	if host == "" {
		_ = public.Close()
		return
	}
	s.routesMu.RLock()
	route := s.httpsRoutes[host]
	s.routesMu.RUnlock()
	if route == nil {
		s.logger.Debug("https unknown sni", "sni", host)
		_ = public.Close()
		return
	}

	tunnelConn, err := s.openTunnel(s.runContext(), route.pool, route.clientID, "tcp", route.target)
	if err != nil {
		s.logger.Warn("open tunnel for https failed", "client", route.clientID, "sni", host, "err", err)
		_ = public.Close()
		return
	}
	if err := tunnelConn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = tunnelConn.Close()
		_ = public.Close()
		return
	}
	if _, err := tunnelConn.Write(raw); err != nil {
		_ = tunnelConn.Close()
		_ = public.Close()
		return
	}
	if err := tunnelConn.SetWriteDeadline(time.Time{}); err != nil {
		_ = tunnelConn.Close()
		_ = public.Close()
		return
	}
	copyBidirectional(public, tunnelConn)
}
