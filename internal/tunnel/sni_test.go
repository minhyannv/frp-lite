package tunnel

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type readerConn struct {
	r io.Reader
}

func (c *readerConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *readerConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *readerConn) Close() error                     { return nil }
func (c *readerConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *readerConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *readerConn) SetDeadline(time.Time) error      { return nil }
func (c *readerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *readerConn) SetWriteDeadline(time.Time) error { return nil }

func TestReadClientHelloSNI(t *testing.T) {
	t.Run("sni present", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		done := make(chan error, 1)
		go func() {
			tc := tls.Client(clientConn, &tls.Config{
				ServerName:         "tls.test",
				InsecureSkipVerify: true,
			})
			done <- tc.Handshake()
		}()

		sni, raw, err := readClientHello(serverConn)
		_ = serverConn.Close()
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("tls handshake goroutine did not finish")
		}
		if err != nil {
			t.Fatalf("readClientHello: %v", err)
		}
		if sni != "tls.test" {
			t.Fatalf("sni = %q, want tls.test", sni)
		}
		if len(raw) < 5 || raw[0] != recordTypeHandshake {
			t.Fatalf("raw ClientHello malformed: len=%d", len(raw))
		}
	})

	t.Run("no sni", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		done := make(chan error, 1)
		go func() {
			tc := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			done <- tc.Handshake()
		}()

		sni, _, err := readClientHello(serverConn)
		_ = serverConn.Close()
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("tls handshake goroutine did not finish")
		}
		if err != nil {
			t.Fatalf("readClientHello: %v", err)
		}
		if sni != "" {
			t.Fatalf("sni = %q, want empty", sni)
		}
	})
}

func TestReadClientHelloMalformed(t *testing.T) {
	tests := []struct {
		name   string
		data   []byte
		target error
	}{
		{"not tls", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), errNotTLSHandshake},
		{"truncated header", []byte{22, 3, 1, 0}, io.ErrUnexpectedEOF},
		{"zero record", []byte{22, 3, 1, 0, 0}, nil},
		{"malformed hello", []byte{22, 3, 1, 0, 4, 1, 0, 0, 0}, errMalformedHello},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := readClientHello(&readerConn{r: strings.NewReader(string(tt.data))})
			if tt.target != nil {
				if !errors.Is(err, tt.target) {
					t.Fatalf("err = %v, want %v", err, tt.target)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error for %s", tt.name)
			}
		})
	}
}
