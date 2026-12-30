package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"frp-lite/internal/config"
)

type stubConn struct {
	id     int
	closed atomic.Bool
}

func (c *stubConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *stubConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *stubConn) Close() error                     { c.closed.Store(true); return nil }
func (c *stubConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *stubConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func TestPoolPutGet(t *testing.T) {
	p := NewPool(2)
	defer p.Close()
	c := &stubConn{id: 1}
	if err := p.Put(c); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if p.Len() != 1 {
		t.Fatalf("Len = %d, want 1", p.Len())
	}
	got, err := p.Get(context.Background())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != c {
		t.Fatalf("Get returned wrong conn")
	}
	if p.Len() != 0 {
		t.Fatalf("Len = %d, want 0", p.Len())
	}
}

func TestPoolGetTimeout(t *testing.T) {
	p := NewPool(1)
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.Get(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get error = %v, want DeadlineExceeded", err)
	}
}

func TestPoolFullAndClose(t *testing.T) {
	p := NewPool(1)
	c1 := &stubConn{id: 1}
	c2 := &stubConn{id: 2}
	if err := p.Put(c1); err != nil {
		t.Fatalf("Put c1: %v", err)
	}
	if err := p.Put(c2); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("Put c2 error = %v, want ErrPoolFull", err)
	}
	if !c2.closed.Load() {
		t.Fatalf("oversized conn should be closed")
	}
	p.Close()
	if !c1.closed.Load() {
		t.Fatalf("idle conn should be closed on Close")
	}
	if _, err := p.Get(context.Background()); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("Get after Close error = %v, want ErrPoolClosed", err)
	}
	p.Close()

	c3 := &stubConn{id: 3}
	if err := p.Put(c3); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("Put after Close error = %v, want ErrPoolClosed", err)
	}
	if !c3.closed.Load() {
		t.Fatalf("Put after Close should close conn")
	}
}

func TestPoolDrain(t *testing.T) {
	p := NewPool(4)
	c1 := &stubConn{id: 1}
	c2 := &stubConn{id: 2}
	if err := p.Put(c1); err != nil {
		t.Fatalf("Put c1: %v", err)
	}
	if err := p.Put(c2); err != nil {
		t.Fatalf("Put c2: %v", err)
	}
	p.Drain()
	if p.Len() != 0 {
		t.Fatalf("Len after Drain = %d, want 0", p.Len())
	}
	if !c1.closed.Load() || !c2.closed.Load() {
		t.Fatalf("Drain should close idle conns")
	}
	c3 := &stubConn{id: 3}
	if err := p.Put(c3); err != nil {
		t.Fatalf("Put after Drain: %v", err)
	}
	p.Close()
}

func TestPoolConcurrentPut(t *testing.T) {
	p := NewPool(500)
	defer p.Close()
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if err := p.Put(&stubConn{id: base*20 + i}); err != nil {
					t.Errorf("Put: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
	if p.Len() != 200 {
		t.Fatalf("Len = %d, want 200", p.Len())
	}
}

func TestRegistry(t *testing.T) {
	clients := []config.ClientSpec{
		{ID: "a", Token: "ta"},
		{ID: "b", Token: "tb"},
	}
	r := NewRegistry(clients)
	defer r.Close()

	specA, pool, ok := r.Auth("ta")
	if !ok || specA.ID != "a" || specA.Token != "ta" || pool == nil {
		t.Fatalf("Auth(ta) = spec id %q, pool=%v, ok=%v", specA.ID, pool, ok)
	}
	if pool != r.PoolByID("a") {
		t.Fatalf("PoolByID mismatch")
	}
	if _, _, ok := r.Auth("wrong"); ok {
		t.Fatalf("Auth(wrong) should fail")
	}
	if r.PoolByID("missing") != nil {
		t.Fatalf("PoolByID(missing) should be nil")
	}

	c1 := &stubConn{id: 1}
	if err := pool.Put(c1); err != nil {
		t.Fatal(err)
	}
	if r.IdleCount("a") != 1 {
		t.Fatalf("IdleCount(a) = %d, want 1", r.IdleCount("a"))
	}

	_, poolB, ok := r.Auth("tb")
	if !ok || poolB == nil {
		t.Fatalf("Auth(tb) failed")
	}
	if poolB == pool || r.PoolByID("b") == r.PoolByID("a") {
		t.Fatalf("clients must have separate pools")
	}
}
