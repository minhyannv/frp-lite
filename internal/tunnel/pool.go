package tunnel

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"sync"

	"frp-lite/internal/config"
)

const maxIdlePerClient = 128

var (
	ErrPoolClosed = errors.New("tunnel: pool closed")
	ErrPoolFull   = errors.New("tunnel: pool full")
)

type Pool struct {
	mu     sync.Mutex
	idle   chan net.Conn
	closed bool
}

func NewPool(capacity int) *Pool {
	if capacity <= 0 {
		capacity = maxIdlePerClient
	}
	return &Pool{idle: make(chan net.Conn, capacity)}
}

func (p *Pool) Put(conn net.Conn) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = conn.Close()
		return ErrPoolClosed
	}
	select {
	case p.idle <- conn:
		return nil
	default:
		_ = conn.Close()
		return ErrPoolFull
	}
}

func (p *Pool) Get(ctx context.Context) (net.Conn, error) {
	select {
	case conn, ok := <-p.idle:
		if !ok || conn == nil {
			return nil, ErrPoolClosed
		}
		return conn, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *Pool) Len() int {
	return len(p.idle)
}

func (p *Pool) Drain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	for {
		select {
		case conn := <-p.idle:
			if conn != nil {
				_ = conn.Close()
			}
		default:
			return
		}
	}
}

func (p *Pool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	for {
		select {
		case conn := <-p.idle:
			if conn != nil {
				_ = conn.Close()
			}
		default:
			close(p.idle)
			return
		}
	}
}

type registryEntry struct {
	spec       config.ClientSpec
	pool       *Pool
	tokenBytes []byte
}

type Registry struct {
	mu   sync.RWMutex
	byID map[string]*registryEntry
}

func NewRegistry(clients []config.ClientSpec) *Registry {
	r := &Registry{byID: make(map[string]*registryEntry, len(clients))}
	for _, c := range clients {
		r.byID[c.ID] = &registryEntry{
			spec:       c,
			pool:       NewPool(maxIdlePerClient),
			tokenBytes: []byte(c.Token),
		}
	}
	return r
}

func (r *Registry) Auth(token string) (config.ClientSpec, *Pool, bool) {
	tokenBytes := []byte(token)
	r.mu.RLock()
	var matched *registryEntry
	for _, e := range r.byID {
		if subtle.ConstantTimeCompare(e.tokenBytes, tokenBytes) == 1 {
			matched = e
		}
	}
	r.mu.RUnlock()
	if matched == nil {
		return config.ClientSpec{}, nil, false
	}
	return matched.spec, matched.pool, true
}

func (r *Registry) PoolByID(id string) *Pool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if e, ok := r.byID[id]; ok {
		return e.pool
	}
	return nil
}

func (r *Registry) IdleCount(id string) int {
	pool := r.PoolByID(id)
	if pool == nil {
		return 0
	}
	return pool.Len()
}

func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, e := range r.byID {
		if e.pool != nil {
			e.pool.Close()
		}
		delete(r.byID, id)
	}
}
