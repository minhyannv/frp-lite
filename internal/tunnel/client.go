package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"frp-lite/internal/config"
	"frp-lite/internal/proto"
)

const (
	clientDialTimeout  = 5 * time.Second
	handshakeTimeout   = 5 * time.Second
	heartbeatInterval  = 20 * time.Second
	controlReadTimeout = 45 * time.Second
	initialBackoff     = time.Second
	maxBackoff         = 30 * time.Second
)

var ErrClientClosed = errors.New("tunnel: client closed")

type Client struct {
	cfg    *config.ClientConfig
	logger *slog.Logger

	mu     sync.Mutex
	closed bool
	cancel context.CancelFunc
}

func NewClient(cfg *config.ClientConfig, logger *slog.Logger) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("nil client config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{cfg: cfg, logger: logger}, nil
}

func (c *Client) Run(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.mu.Unlock()
	defer cancel()

	backoff := initialBackoff
	for {
		if runCtx.Err() != nil {
			return nil
		}
		registered, err := c.runSession(runCtx)
		if runCtx.Err() != nil {
			return nil
		}
		if err == nil {
			err = errors.New("session closed")
		}
		if registered {
			backoff = initialBackoff
		}
		c.logger.Warn("client session ended", "err", err, "retry_in", backoff.String())
		if !sleepContext(runCtx, backoff) {
			return nil
		}
		backoff = nextBackoff(backoff)
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (c *Client) runSession(ctx context.Context) (bool, error) {
	control, br, err := c.dialAndAuth(ctx, proto.FormatControl(c.cfg.Token))
	if err != nil {
		return false, fmt.Errorf("connect control: %w", err)
	}
	defer control.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = control.Close()
	})
	defer stop()

	if err := c.register(control, br); err != nil {
		return false, err
	}
	return true, c.serveSession(ctx, control, br)
}

func (c *Client) register(control net.Conn, br *bufio.Reader) error {
	payload, err := json.Marshal(c.cfg.Routes)
	if err != nil {
		return fmt.Errorf("marshal routes: %w", err)
	}
	_ = control.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := proto.WriteLineLimited(control, proto.FormatRegister(payload), proto.MaxRegisterBytes); err != nil {
		return fmt.Errorf("send register: %w", err)
	}
	line, err := proto.ReadLineLimited(br, proto.MaxRegisterBytes)
	if err != nil {
		return fmt.Errorf("read register response: %w", err)
	}
	if line != proto.OKLine {
		if reason, ok := proto.ParseErr(line); ok {
			return fmt.Errorf("server rejected registration: %s", reason)
		}
		return fmt.Errorf("unexpected register response %q", line)
	}
	_ = control.SetDeadline(time.Time{})
	return nil
}

func (c *Client) serveSession(ctx context.Context, control net.Conn, br *bufio.Reader) error {
	sessionCtx, cancel := context.WithCancel(ctx)
	var workerWG sync.WaitGroup
	var connWG sync.WaitGroup
	defer func() {
		cancel()
		_ = control.Close()
		workerWG.Wait()
		connWG.Wait()
	}()

	poolSize := c.cfg.PoolSize
	if poolSize <= 0 {
		poolSize = config.DefaultPoolSize
	}
	for i := 0; i < poolSize; i++ {
		workerWG.Add(1)
		go func(idx int) {
			defer workerWG.Done()
			c.worker(sessionCtx, idx, &connWG)
		}(i)
	}

	hbCtx, hbCancel := context.WithCancel(sessionCtx)
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				_ = control.SetWriteDeadline(time.Now().Add(handshakeTimeout))
				if err := proto.WriteLine(control, proto.PingLine); err != nil {
					_ = control.Close()
					return
				}
				_ = control.SetWriteDeadline(time.Time{})
			}
		}
	}()
	defer func() {
		hbCancel()
		<-hbDone
	}()

	for {
		_ = control.SetReadDeadline(time.Now().Add(controlReadTimeout))
		line, err := proto.ReadLine(br)
		if err != nil {
			return fmt.Errorf("control connection closed: %w", err)
		}
		if line != proto.OKLine {
			return fmt.Errorf("unexpected control response %q", line)
		}
	}
}

func (c *Client) dialAndAuth(ctx context.Context, firstLine string) (net.Conn, *bufio.Reader, error) {
	dialer := &net.Dialer{Timeout: clientDialTimeout, KeepAlive: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", c.cfg.Server)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := proto.WriteLine(conn, firstLine); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	line, err := proto.ReadLine(br)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if line != proto.OKLine {
		_ = conn.Close()
		if reason, ok := proto.ParseErr(line); ok {
			return nil, nil, fmt.Errorf("server rejected connection: %s", reason)
		}
		return nil, nil, fmt.Errorf("unexpected handshake response %q", line)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

func (c *Client) worker(ctx context.Context, idx int, connWG *sync.WaitGroup) {
	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		conn, br, err := c.dialAndAuth(ctx, proto.FormatToken(c.cfg.Token))
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.logger.Warn("client connect failed", "worker", idx, "err", err, "retry_in", backoff.String())
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		backoff = initialBackoff
		stop := context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		line, err := proto.ReadLine(br)
		if err != nil {
			stop()
			_ = conn.Close()
			if ctx.Err() != nil {
				return
			}
			c.logger.Warn("client wait CONNECT failed", "worker", idx, "err", err)
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		network, target, ok := proto.ParseConnect(line)
		if !ok {
			stop()
			_ = conn.Close()
			c.logger.Warn("client received malformed command", "worker", idx)
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			defer stop()
			defer conn.Close()
			c.handleConnect(ctx, network, conn, br, target)
		}()
	}
}

func (c *Client) handleConnect(ctx context.Context, network string, tunnelConn net.Conn, tunnelReader *bufio.Reader, target string) {
	dialer := &net.Dialer{Timeout: clientDialTimeout, KeepAlive: 15 * time.Second}
	local, err := dialer.DialContext(ctx, network, target)
	if err != nil {
		c.logger.Warn("client dial target failed", "network", network, "target", target, "err", err)
		return
	}
	if network == "udp" {
		forwardUDP(ctx, tunnelConn, tunnelReader, local)
		return
	}
	stop := context.AfterFunc(ctx, func() {
		_ = local.Close()
	})
	defer stop()
	copyBidirectionalWithSrc(tunnelConn, tunnelReader, local)
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}
