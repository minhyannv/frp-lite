package tunnel

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"frp-lite/internal/proto"
)

const (
	udpIdleTimeout      = 60 * time.Second
	udpSessionQueueSize = 64
	udpRetryDelay       = 10 * time.Millisecond
)

// udpPacketConn 抽象 UDP 监听 socket，便于注入错误做恢复测试。
type udpPacketConn interface {
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	Close() error
	LocalAddr() net.Addr
}

type udpListener struct {
	conn     udpPacketConn
	addr     string
	clientID string
	pool     *Pool
	target   string
	srv      *Server

	mu       sync.Mutex
	sessions map[string]*udpSession
	closed   bool
}

func newUDPListener(conn udpPacketConn, srv *Server, clientID string, pool *Pool, target string) *udpListener {
	return &udpListener{
		conn:     conn,
		addr:     conn.LocalAddr().String(),
		clientID: clientID,
		pool:     pool,
		target:   target,
		srv:      srv,
		sessions: make(map[string]*udpSession),
	}
}

func (s *Server) serveUDP(ul *udpListener) {
	buf := make([]byte, proto.MaxPacketBytes)
	for {
		n, remote, err := ul.conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// 暂时性错误（如 ICMP 引发的 WSAECONNRESET）不终止监听；
			// 短暂退避避免持续错误时忙循环。
			s.logger.Warn("udp read failed", "listen", ul.addr, "err", err)
			time.Sleep(udpRetryDelay)
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		ul.dispatch(packet, remote)
	}
}

func (u *udpListener) dispatch(packet []byte, remote *net.UDPAddr) {
	key := remote.String()
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	sess := u.sessions[key]
	if sess == nil {
		if !u.srv.connLim.acquire() {
			u.mu.Unlock()
			u.srv.logger.Warn("max connections reached, dropping udp packet", "listen", u.addr, "remote", key)
			return
		}
		sess = newUDPSession(u, key, remote)
		u.sessions[key] = sess
		u.srv.wg.Add(1)
		go func() {
			defer u.srv.wg.Done()
			sess.run()
		}()
	}
	u.mu.Unlock()
	sess.enqueue(packet)
}

func (u *udpListener) removeSession(key string, sess *udpSession) {
	u.mu.Lock()
	if u.sessions[key] == sess {
		delete(u.sessions, key)
	}
	u.mu.Unlock()
}

func (u *udpListener) close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	sessions := make([]*udpSession, 0, len(u.sessions))
	for key, sess := range u.sessions {
		sessions = append(sessions, sess)
		delete(u.sessions, key)
	}
	u.mu.Unlock()

	_ = u.conn.Close()
	for _, sess := range sessions {
		sess.close()
	}
}

type udpSession struct {
	ul       *udpListener
	key      string
	remote   *net.UDPAddr
	out      chan []byte
	activity chan struct{}
	done     chan struct{}
	closeOne sync.Once
}

func newUDPSession(ul *udpListener, key string, remote *net.UDPAddr) *udpSession {
	return &udpSession{
		ul:       ul,
		key:      key,
		remote:   remote,
		out:      make(chan []byte, udpSessionQueueSize),
		activity: make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
}

func (s *udpSession) close() {
	s.closeOne.Do(func() {
		s.ul.removeSession(s.key, s)
		close(s.done)
	})
}

func (s *udpSession) enqueue(packet []byte) {
	select {
	case s.out <- packet:
	case <-s.done:
	default:
	}
}

func (s *udpSession) touch() {
	select {
	case s.activity <- struct{}{}:
	default:
	}
}

func (s *udpSession) run() {
	defer s.close()
	defer s.ul.srv.connLim.release()

	ctx := s.ul.srv.runContext()
	tunnelConn, err := s.ul.srv.openTunnel(ctx, s.ul.pool, s.ul.clientID, "udp", s.ul.target)
	if err != nil {
		s.ul.srv.logger.Warn("open tunnel for udp failed", "client", s.ul.clientID, "target", s.ul.target, "remote", s.key, "err", err)
		return
	}

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		s.readLoop(tunnelConn)
	}()
	defer func() {
		_ = tunnelConn.Close()
		<-readerDone
	}()

	serverDone := ctx.Done()
	timer := time.NewTimer(udpIdleTimeout)
	defer timer.Stop()
	for {
		select {
		case packet := <-s.out:
			if err := proto.WritePacket(tunnelConn, packet); err != nil {
				return
			}
			resetTimer(timer, udpIdleTimeout)
		case <-s.activity:
			resetTimer(timer, udpIdleTimeout)
		case <-timer.C:
			return
		case <-s.done:
			return
		case <-serverDone:
			return
		}
	}
}

func (s *udpSession) readLoop(tunnelConn net.Conn) {
	for {
		packet, err := proto.ReadPacket(tunnelConn)
		if err != nil {
			s.close()
			return
		}
		s.touch()
		if _, err := s.ul.conn.WriteToUDP(packet, s.remote); err != nil {
			s.close()
			return
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func forwardUDP(ctx context.Context, tunnelConn net.Conn, tunnelReader *bufio.Reader, local net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		_ = tunnelConn.Close()
		_ = local.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer local.Close()
		defer tunnelConn.Close()
		for {
			packet, err := proto.ReadPacket(tunnelReader)
			if err != nil {
				return
			}
			if _, err := local.Write(packet); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer local.Close()
		defer tunnelConn.Close()
		buf := make([]byte, proto.MaxPacketBytes)
		for {
			n, err := local.Read(buf)
			if err != nil {
				return
			}
			if err := proto.WritePacket(tunnelConn, buf[:n]); err != nil {
				return
			}
		}
	}()
	wg.Wait()
}
