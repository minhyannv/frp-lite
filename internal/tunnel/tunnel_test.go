package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"frp-lite/internal/config"
	"frp-lite/internal/proto"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// 服务端强制 token 至少 16 字符，测试统一使用合规长度的常量。
const (
	testToken  = "token-0123456789abcdef"
	testTokenA = "token-aaaaaaaaaaaaaaaa"
	testTokenB = "token-bbbbbbbbbbbbbbbb"
	testTokenC = "token-cccccccccccccccc"
)

func startServer(t *testing.T, cfg *config.ServerConfig) *Server {
	t.Helper()
	srv, err := NewServer(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv
}

func startClientWithConfig(t *testing.T, cfg *config.ClientConfig) (*Client, func()) {
	t.Helper()
	client, err := NewClient(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := client.Run(ctx); err != nil {
			t.Logf("client run: %v", err)
		}
	}()
	stop := func() {
		cancel()
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("client did not stop in time")
		}
	}
	t.Cleanup(stop)
	return client, stop
}

func startClient(t *testing.T, serverAddr, token string, poolSize int, routes config.Routes) *Client {
	t.Helper()
	client, _ := startClientWithConfig(t, &config.ClientConfig{
		Server:   serverAddr,
		Token:    token,
		PoolSize: poolSize,
		Routes:   routes,
	})
	return client
}

func waitIdle(t *testing.T, srv *Server, clientID string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.IdleCount(clientID) >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d idle connections for client %q (got %d)", want, clientID, srv.IdleCount(clientID))
}

func waitTCPAddr(t *testing.T, srv *Server, listen string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr := srv.TCPAddr(listen); addr != "" {
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for tcp listener %q", listen)
	return ""
}

func waitUDPAddr(t *testing.T, srv *Server, listen string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr := srv.UDPAddr(listen); addr != "" {
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for udp listener %q", listen)
	return ""
}

func waitTCPGone(t *testing.T, srv *Server, listen string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.TCPAddr(listen) == "" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for tcp listener %q to be removed", listen)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startReplyServer(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, reply)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startUDPEchoServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	go func() {
		buf := make([]byte, proto.MaxPacketBytes)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String()
}

func newNamedHandler(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "name=%s host=%s path=%s query=%s", name, r.Host, r.URL.Path, r.URL.RawQuery)
	})
}

func startHTTPServer(t *testing.T, name string) string {
	t.Helper()
	srv := httptest.NewServer(newNamedHandler(name))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func startHTTPSServer(t *testing.T, name string) string {
	t.Helper()
	srv := httptest.NewTLSServer(newNamedHandler(name))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func generateTLSCert(t *testing.T, dnsNames ...string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	commonName := "localhost"
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, certPEM
}

func startTLSServer(t *testing.T, cert tls.Certificate, name string) string {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	srv := &http.Server{Handler: newNamedHandler(name)}
	go func() {
		_ = srv.Serve(tlsLn)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return rawLn.Addr().String()
}

func tcpRoundTrip(t *testing.T, addr, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo = %q, want %q", buf, payload)
	}
}

func udpRoundTrip(t *testing.T, addr, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, len(payload)+16)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	if string(buf[:n]) != payload {
		t.Fatalf("udp echo = %q, want %q", buf[:n], payload)
	}
}

func readReply(t *testing.T, addr string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return string(data)
}

func newHTTPClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

func doHostRequest(t *testing.T, client *http.Client, rawURL, host string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s (Host %s): %v", rawURL, host, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

func TestServerLogsUseIDNotToken(t *testing.T) {
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	token := "super-secret-token-for-logs"
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: token}},
	}
	srv, err := NewServer(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	line := rawRegister(t, srv.TunnelAddr(), token, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "a.test", Target: "127.0.0.1:3000"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "http_addr") {
		t.Fatalf("register without http_addr = %q", line)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(logs.String(), "client=home") {
		time.Sleep(10 * time.Millisecond)
	}
	out := logs.String()
	if strings.Contains(out, token) {
		t.Fatalf("logs exposed raw token: %s", out)
	}
	if !strings.Contains(out, "client=home") {
		t.Fatalf("logs missing client id: %s", out)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func registerControl(t *testing.T, tunnelAddr, token string, routes config.Routes) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", tunnelAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.WriteLine(conn, proto.FormatControl(token)); err != nil {
		t.Fatalf("write CONTROL: %v", err)
	}
	line, err := proto.ReadLine(conn)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	if line != proto.OKLine {
		t.Fatalf("control auth = %q, want OK", line)
	}
	payload, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteLineLimited(conn, proto.FormatRegister(payload), proto.MaxRegisterBytes); err != nil {
		t.Fatalf("write REGISTER: %v", err)
	}
	line, err = proto.ReadLine(conn)
	if err != nil {
		t.Fatalf("read register response: %v", err)
	}
	return conn
}

func rawRegister(t *testing.T, tunnelAddr, token string, routes config.Routes) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", tunnelAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.WriteLine(conn, proto.FormatControl(token)); err != nil {
		t.Fatalf("write CONTROL: %v", err)
	}
	line, err := proto.ReadLine(conn)
	if err != nil || line != proto.OKLine {
		t.Fatalf("control auth = %q err=%v", line, err)
	}
	payload, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteLineLimited(conn, proto.FormatRegister(payload), proto.MaxRegisterBytes); err != nil {
		t.Fatalf("write REGISTER: %v", err)
	}
	line, err = proto.ReadLine(conn)
	if err != nil {
		t.Fatalf("read register response: %v", err)
	}
	return line
}

func TestTCPForwarding(t *testing.T) {
	echoAddr := startEchoServer(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		TCP: []config.TCPRoute{{Listen: "127.0.0.1:0", Target: echoAddr}},
	})
	waitIdle(t, srv, "home", 2)

	publicAddr := waitTCPAddr(t, srv, "127.0.0.1:0")
	for i := 0; i < 5; i++ {
		tcpRoundTrip(t, publicAddr, fmt.Sprintf("hello-%d", i))
	}
}

func TestUDPForwarding(t *testing.T) {
	echoAddr := startUDPEchoServer(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		UDP: []config.UDPRoute{{Listen: "127.0.0.1:0", Target: echoAddr}},
	})
	waitIdle(t, srv, "home", 2)

	publicAddr := waitUDPAddr(t, srv, "127.0.0.1:0")
	for i := 0; i < 5; i++ {
		udpRoundTrip(t, publicAddr, fmt.Sprintf("udp-%d", i))
	}

	conn, err := net.DialTimeout("udp", publicAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 3; i++ {
		payload := strings.Repeat(fmt.Sprintf("p%d", i), 100)
		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, len(payload)+16)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(buf[:n]) != payload {
			t.Fatalf("payload mismatch len=%d want=%d", n, len(payload))
		}
	}
}

func TestHTTPProxy(t *testing.T) {
	webAddr := startHTTPServer(t, "web1")
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "app.test", Target: webAddr}},
	})
	waitIdle(t, srv, "home", 2)

	client := newHTTPClient()
	base := "http://" + srv.HTTPAddr()

	resp, body := doHostRequest(t, client, base+"/hello?x=1", "app.test")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	for _, want := range []string{"name=web1", "host=app.test", "path=/hello", "query=x=1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %q missing %q", body, want)
		}
	}

	resp, body = doHostRequest(t, client, base+"/case", "APP.TEST:1234")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("normalized host status = %d, body = %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "name=web1") || !strings.Contains(body, "path=/case") {
		t.Fatalf("unexpected normalized host body: %q", body)
	}

	resp, body = doHostRequest(t, client, base+"/", "nope.test")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", resp.StatusCode)
	}
	if !strings.Contains(body, "unknown host") {
		t.Fatalf("unknown host body = %q", body)
	}
}

func TestMultiClientIsolation(t *testing.T) {
	tcpA := startReplyServer(t, "alpha-tcp")
	tcpB := startReplyServer(t, "beta-tcp")
	httpA := startHTTPServer(t, "alpha")
	httpB := startHTTPServer(t, "beta")

	listenA := "127.0.0.1:0"
	listenB := freeAddr(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients: []config.ClientSpec{
			{ID: "a", Token: testTokenA},
			{ID: "b", Token: testTokenB},
		},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testTokenA, 2, config.Routes{
		TCP:  []config.TCPRoute{{Listen: listenA, Target: tcpA}},
		HTTP: []config.HTTPRoute{{Host: "a.test", Target: httpA}},
	})
	startClient(t, srv.TunnelAddr(), testTokenB, 2, config.Routes{
		TCP:  []config.TCPRoute{{Listen: listenB, Target: tcpB}},
		HTTP: []config.HTTPRoute{{Host: "b.test", Target: httpB}},
	})
	waitIdle(t, srv, "a", 2)
	waitIdle(t, srv, "b", 2)

	if got := readReply(t, waitTCPAddr(t, srv, listenA)); got != "alpha-tcp" {
		t.Fatalf("tcp a = %q", got)
	}
	if got := readReply(t, waitTCPAddr(t, srv, listenB)); got != "beta-tcp" {
		t.Fatalf("tcp b = %q", got)
	}
	client := newHTTPClient()
	base := "http://" + srv.HTTPAddr()
	if _, body := doHostRequest(t, client, base+"/", "a.test"); !strings.Contains(body, "name=alpha") {
		t.Fatalf("http a body = %q", body)
	}
	if _, body := doHostRequest(t, client, base+"/", "b.test"); !strings.Contains(body, "name=beta") {
		t.Fatalf("http b body = %q", body)
	}
}

func TestInvalidTokenRejected(t *testing.T) {
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)

	for _, tc := range []struct {
		name string
		line string
	}{
		{"data", proto.FormatToken("wrong")},
		{"control", proto.FormatControl("wrong")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if err := proto.WriteLine(conn, tc.line); err != nil {
				t.Fatal(err)
			}
			line, err := proto.ReadLine(conn)
			if err != nil {
				t.Fatalf("read ERR: %v", err)
			}
			if line != proto.FormatErr("unauthorized") {
				t.Fatalf("line = %q, want ERR unauthorized", line)
			}
			if _, err := proto.ReadLine(conn); err == nil {
				t.Fatalf("expected connection to be closed after rejection")
			}
		})
	}

	goodConn, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer goodConn.Close()
	if err := proto.WriteLine(goodConn, proto.FormatToken(testToken)); err != nil {
		t.Fatal(err)
	}
	line, err := proto.ReadLine(goodConn)
	if err != nil {
		t.Fatalf("read OK: %v", err)
	}
	if line != proto.OKLine {
		t.Fatalf("line = %q, want OK", line)
	}
	waitIdle(t, srv, "home", 1)
}

func TestUpstreamFailure(t *testing.T) {
	deadAddr := freeAddr(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		TCP:  []config.TCPRoute{{Listen: "127.0.0.1:0", Target: deadAddr}},
		HTTP: []config.HTTPRoute{{Host: "down.test", Target: deadAddr}},
	})
	waitIdle(t, srv, "home", 2)

	resp, body := doHostRequest(t, newHTTPClient(), "http://"+srv.HTTPAddr()+"/", "down.test")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if !strings.Contains(body, "upstream unavailable") {
		t.Fatalf("body = %q", body)
	}

	conn, err := net.DialTimeout("tcp", waitTCPAddr(t, srv, "127.0.0.1:0"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp mapping: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err == nil {
		t.Fatalf("expected closed public connection")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("timed out waiting for public connection to close")
	}
}

func TestReplenish(t *testing.T) {
	echoAddr := startEchoServer(t)
	webAddr := startHTTPServer(t, "web")
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		TCP:  []config.TCPRoute{{Listen: "127.0.0.1:0", Target: echoAddr}},
		HTTP: []config.HTTPRoute{{Host: "repl.test", Target: webAddr}},
	})
	waitIdle(t, srv, "home", 2)

	publicTCP := waitTCPAddr(t, srv, "127.0.0.1:0")
	for i := 0; i < 5; i++ {
		tcpRoundTrip(t, publicTCP, fmt.Sprintf("tcp-%d", i))
	}

	base := "http://" + srv.HTTPAddr()
	client := newHTTPClient()
	for i := 0; i < 5; i++ {
		resp, body := doHostRequest(t, client, base+"/seq", "repl.test")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "name=web") {
			t.Fatalf("sequential http %d: status=%d body=%q", i, resp.StatusCode, body)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, base+fmt.Sprintf("/c/%d", idx), nil)
			if err != nil {
				errCh <- err.Error()
				return
			}
			req.Host = "repl.test"
			cli := &http.Client{Timeout: 5 * time.Second}
			resp, err := cli.Do(req)
			if err != nil {
				errCh <- err.Error()
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "path=/c/") {
				errCh <- fmt.Sprintf("bad response status=%d body=%q", resp.StatusCode, body)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Error(e)
	}
}

func TestHTTPBackendHTTPS(t *testing.T) {
	plainAddr := startHTTPServer(t, "plain")
	secureAddr := startHTTPSServer(t, "secure")
	caCert, caPEM := generateTLSCert(t, "secure.custom.test")
	customAddr := startTLSServer(t, caCert, "custom-ca")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		HTTP: []config.HTTPRoute{
			{Host: "plain.test", Target: plainAddr},
			{Host: "secure.test", Target: "https://" + secureAddr, TLSInsecureSkipVerify: true},
			{Host: "strict.test", Target: "https://" + secureAddr},
			{
				Host:          "ca.test",
				Target:        "https://" + customAddr,
				TLSCAFile:     caFile,
				TLSServerName: "Secure.Custom.Test",
			},
			{
				Host:          "badname.test",
				Target:        "https://" + customAddr,
				TLSCAFile:     caFile,
				TLSServerName: "wrong.test",
			},
		},
	})
	waitIdle(t, srv, "home", 2)

	client := newHTTPClient()
	base := "http://" + srv.HTTPAddr()
	resp, body := doHostRequest(t, client, base+"/plain", "plain.test")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "name=plain") {
		t.Fatalf("http target: status=%d body=%q", resp.StatusCode, body)
	}
	resp, body = doHostRequest(t, client, base+"/secure", "secure.test")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "name=secure") {
		t.Fatalf("https backend skip verify: status=%d body=%q", resp.StatusCode, body)
	}
	resp, body = doHostRequest(t, client, base+"/strict", "strict.test")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "upstream unavailable") {
		t.Fatalf("strict https backend: status=%d body=%q", resp.StatusCode, body)
	}
	resp, body = doHostRequest(t, client, base+"/ca", "ca.test")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "name=custom-ca") {
		t.Fatalf("https backend custom CA: status=%d body=%q", resp.StatusCode, body)
	}
	resp, body = doHostRequest(t, client, base+"/badname", "badname.test")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "upstream unavailable") {
		t.Fatalf("https backend wrong server name: status=%d body=%q", resp.StatusCode, body)
	}
}

func TestHTTPSPassthroughSNI(t *testing.T) {
	cert, certPEM := generateTLSCert(t, "tls.test")
	tlsTarget := startTLSServer(t, cert, "tls-backend")
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPSAddr:  "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		HTTPS: []config.HTTPSRoute{{Host: "TLS.Test", Target: tlsTarget}},
	})
	waitIdle(t, srv, "home", 2)

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to append root certificate")
	}
	httpsAddr := srv.HTTPSAddr()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, "tcp", httpsAddr)
			},
			TLSClientConfig: &tls.Config{
				ServerName: "tls.test",
				RootCAs:    roots,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
	resp, body := doHostRequest(t, client, "https://tls.test/hello?x=1", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	for _, want := range []string{"name=tls-backend", "host=tls.test", "path=/hello", "query=x=1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %q missing %q", body, want)
		}
	}

	badConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", httpsAddr, &tls.Config{
		ServerName:         "unknown.test",
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = badConn.Close()
		t.Fatalf("expected TLS handshake failure for unknown SNI")
	}
}

func TestRegisterConflictAndPolicy(t *testing.T) {
	listenA := freeAddr(t)
	allowedTCP := freeAddr(t)
	allowedUDP := freeUDPListenerAddr(t)
	disallowedTCP := freeAddr(t)
	disallowedUDP := freeUDPListenerAddr(t)
	allowedTCPPort := portOf(t, allowedTCP)
	allowedUDPPort := portOf(t, allowedUDP)

	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		HTTPSAddr:  "127.0.0.1:0",
		Clients: []config.ClientSpec{
			{ID: "a", Token: testTokenA},
			{ID: "b", Token: testTokenB},
			{
				ID:            "c",
				Token:         testTokenC,
				AllowTCPPorts: []config.PortRange{{Start: allowedTCPPort, End: allowedTCPPort}},
				AllowUDPPorts: []config.PortRange{{Start: allowedUDPPort, End: allowedUDPPort}},
				AllowHosts:    []string{"ok.test", "*.sub.test"},
			},
		},
	}
	srv := startServer(t, cfg)

	connA := registerControl(t, srv.TunnelAddr(), testTokenA, config.Routes{
		TCP:   []config.TCPRoute{{Listen: listenA, Target: "127.0.0.1:22"}},
		HTTP:  []config.HTTPRoute{{Host: "conflict.test", Target: "127.0.0.1:3000"}},
		HTTPS: []config.HTTPSRoute{{Host: "tls.conflict.test", Target: "127.0.0.1:9443"}},
	})
	_ = connA

	line := rawRegister(t, srv.TunnelAddr(), testTokenB, config.Routes{
		TCP: []config.TCPRoute{{Listen: listenA, Target: "127.0.0.1:22"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "already in use") {
		t.Fatalf("duplicate tcp response = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenB, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "conflict.test", Target: "127.0.0.1:3000"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "http host") {
		t.Fatalf("duplicate http response = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenB, config.Routes{
		HTTPS: []config.HTTPSRoute{{Host: "tls.conflict.test", Target: "127.0.0.1:9443"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "https host") {
		t.Fatalf("duplicate https response = %q", line)
	}

	line = rawRegister(t, srv.TunnelAddr(), testTokenC, config.Routes{
		TCP: []config.TCPRoute{{Listen: disallowedTCP, Target: "127.0.0.1:22"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "not allowed") {
		t.Fatalf("disallowed tcp response = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenC, config.Routes{
		UDP: []config.UDPRoute{{Listen: disallowedUDP, Target: "127.0.0.1:53"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "not allowed") {
		t.Fatalf("disallowed udp response = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenC, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "bad.test", Target: "127.0.0.1:3000"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "not allowed") {
		t.Fatalf("disallowed http response = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenC, config.Routes{
		HTTPS: []config.HTTPSRoute{{Host: "bad.test", Target: "127.0.0.1:9443"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "not allowed") {
		t.Fatalf("disallowed https response = %q", line)
	}

	okConn := registerControl(t, srv.TunnelAddr(), testTokenC, config.Routes{
		TCP: []config.TCPRoute{{Listen: allowedTCP, Target: "127.0.0.1:22"}},
		UDP: []config.UDPRoute{{Listen: allowedUDP, Target: "127.0.0.1:53"}},
		HTTP: []config.HTTPRoute{
			{Host: "OK.Test", Target: "127.0.0.1:3000"},
			{Host: "api.sub.test", Target: "127.0.0.1:3001"},
		},
		HTTPS: []config.HTTPSRoute{{Host: "ok.test", Target: "127.0.0.1:9443"}},
	})
	if addr := srv.TCPAddr(allowedTCP); addr == "" {
		t.Fatalf("allowed tcp route not registered")
	}
	if addr := srv.UDPAddr(allowedUDP); addr == "" {
		t.Fatalf("allowed udp route not registered")
	}
	srv.routesMu.RLock()
	_, httpOK := srv.httpRoutes["ok.test"]
	_, wildcardOK := srv.httpRoutes["api.sub.test"]
	_, httpsOK := srv.httpsRoutes["ok.test"]
	srv.routesMu.RUnlock()
	if !httpOK {
		t.Fatalf("allowed http route not registered")
	}
	if !wildcardOK {
		t.Fatalf("wildcard-allowed http route not registered")
	}
	if !httpsOK {
		t.Fatalf("allowed https route not registered")
	}
	_ = okConn

	// Re-registering the same client (same token) should replace its old routes.
	connA2 := registerControl(t, srv.TunnelAddr(), testTokenA, config.Routes{
		TCP: []config.TCPRoute{{Listen: listenA, Target: "127.0.0.1:23"}},
	})
	if addr := srv.TCPAddr(listenA); addr == "" {
		t.Fatalf("re-registered tcp route missing")
	}
	_ = connA2
}

func freeUDPListenerAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	return addr
}

func TestRegisterRequiresListenerAddrs(t *testing.T) {
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "a", Token: testTokenA}},
	}
	srv := startServer(t, cfg)
	line := rawRegister(t, srv.TunnelAddr(), testTokenA, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "a.test", Target: "127.0.0.1:3000"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "http_addr") {
		t.Fatalf("http without listener = %q", line)
	}
	line = rawRegister(t, srv.TunnelAddr(), testTokenA, config.Routes{
		HTTPS: []config.HTTPSRoute{{Host: "a.test", Target: "127.0.0.1:9443"}},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) || !strings.Contains(line, "https_addr") {
		t.Fatalf("https without listener = %q", line)
	}
}

func TestControlDisconnectRemovesRoutes(t *testing.T) {
	reply := startReplyServer(t, "reply")
	web := startHTTPServer(t, "web")
	listen := freeAddr(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	routes := config.Routes{
		TCP:  []config.TCPRoute{{Listen: listen, Target: reply}},
		HTTP: []config.HTTPRoute{{Host: "home.test", Target: web}},
	}
	_, stop := startClientWithConfig(t, &config.ClientConfig{
		Server: srv.TunnelAddr(), Token: testToken, PoolSize: 2, Routes: routes,
	})
	waitIdle(t, srv, "home", 2)
	if got := readReply(t, waitTCPAddr(t, srv, listen)); got != "reply" {
		t.Fatalf("tcp reply = %q", got)
	}
	base := "http://" + srv.HTTPAddr()
	if _, body := doHostRequest(t, newHTTPClient(), base+"/", "home.test"); !strings.Contains(body, "name=web") {
		t.Fatalf("http body = %q", body)
	}

	stop()
	waitTCPGone(t, srv, listen)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.httpRoutesHas("home.test") {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		break
	}
	if srv.httpRoutesHas("home.test") {
		t.Fatalf("http route still present after client stop")
	}
	conn, err := net.DialTimeout("tcp", listen, 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("tcp listener still open after client stop")
	}

	startClient(t, srv.TunnelAddr(), testToken, 2, routes)
	waitIdle(t, srv, "home", 2)
	if got := readReply(t, waitTCPAddr(t, srv, listen)); got != "reply" {
		t.Fatalf("tcp reply after reconnect = %q", got)
	}
	if _, body := doHostRequest(t, newHTTPClient(), base+"/", "home.test"); !strings.Contains(body, "name=web") {
		t.Fatalf("http body after reconnect = %q", body)
	}
}

func (s *Server) httpRoutesHas(host string) bool {
	s.routesMu.RLock()
	defer s.routesMu.RUnlock()
	_, ok := s.httpRoutes[host]
	return ok
}

func TestServerCloseAndContextCancel(t *testing.T) {
	t.Run("close idempotent", func(t *testing.T) {
		cfg := &config.ServerConfig{
			TunnelAddr: "127.0.0.1:0",
			HTTPAddr:   "127.0.0.1:0",
			Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
		}
		srv, err := NewServer(cfg, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		addr := srv.TunnelAddr()
		if err := srv.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := srv.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("tunnel listener still open after Close")
		}
	})

	t.Run("context cancel", func(t *testing.T) {
		cfg := &config.ServerConfig{
			TunnelAddr: "127.0.0.1:0",
			Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
		}
		srv, err := NewServer(cfg, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := srv.Start(ctx); err != nil {
			t.Fatal(err)
		}
		addr := srv.TunnelAddr()
		cancel()
		closed := false
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err != nil {
				closed = true
				break
			}
			_ = conn.Close()
			time.Sleep(20 * time.Millisecond)
		}
		if !closed {
			t.Fatalf("listener still open after context cancel")
		}
		if err := srv.Close(); err != nil {
			t.Fatalf("Close after cancel: %v", err)
		}
	})

	t.Run("dynamic listeners closed", func(t *testing.T) {
		reply := startReplyServer(t, "bye")
		listen := freeAddr(t)
		cfg := &config.ServerConfig{
			TunnelAddr: "127.0.0.1:0",
			Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
		}
		srv := startServer(t, cfg)
		startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
			TCP: []config.TCPRoute{{Listen: listen, Target: reply}},
		})
		waitIdle(t, srv, "home", 2)
		waitTCPAddr(t, srv, listen)
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", listen, 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dynamic tcp listener still open after server Close")
		}
	})
}

type udpReadOp struct {
	n    int
	data []byte
	addr *net.UDPAddr
	err  error
}

// scriptUDPConn 按脚本回放 ReadFromUDP 的结果，用于验证 serveUDP
// 在暂时性错误后仍继续监听。
type scriptUDPConn struct {
	mu       sync.Mutex
	ops      []udpReadOp
	consumed int
}

func (c *scriptUDPConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.consumed >= len(c.ops) {
		return 0, nil, net.ErrClosed
	}
	op := c.ops[c.consumed]
	c.consumed++
	if op.err != nil {
		return 0, nil, op.err
	}
	copy(b, op.data)
	return op.n, op.addr, nil
}

func (c *scriptUDPConn) WriteToUDP([]byte, *net.UDPAddr) (int, error) { return 0, nil }
func (c *scriptUDPConn) Close() error                                 { return nil }
func (c *scriptUDPConn) LocalAddr() net.Addr                          { return &net.UDPAddr{} }

func TestUDPServeSurvivesTransientError(t *testing.T) {
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)

	ops := []udpReadOp{
		{err: errors.New("transient read failure")},
		{n: 5, data: []byte("ping"), addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53210}},
		{err: net.ErrClosed},
	}
	fake := &scriptUDPConn{ops: ops}
	ul := newUDPListener(fake, srv, "home", srv.registry.PoolByID("home"), "127.0.0.1:9")
	srv.serveUDP(ul)
	if fake.consumed != len(ops) {
		t.Fatalf("serveUDP stopped early: consumed %d of %d reads", fake.consumed, len(ops))
	}
}

func TestMaxConnections(t *testing.T) {
	replyAddr := startReplyServer(t, "held")
	cfg := &config.ServerConfig{
		TunnelAddr:     "127.0.0.1:0",
		MaxConnections: 1,
		Clients:        []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		TCP: []config.TCPRoute{{Listen: "127.0.0.1:0", Target: replyAddr}},
	})
	waitIdle(t, srv, "home", 2)

	pub := waitTCPAddr(t, srv, "127.0.0.1:0")
	c1, err := net.DialTimeout("tcp", pub, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	if string(buf) != "held" {
		t.Fatalf("first connection payload = %q", buf)
	}

	c2, err := net.DialTimeout("tcp", pub, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(buf); err == nil {
		t.Fatalf("expected second connection to be rejected while at max_connections")
	}
}

func TestMaxConnectionsHTTP(t *testing.T) {
	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
		fmt.Fprint(w, "slow")
	}))
	cfg := &config.ServerConfig{
		TunnelAddr:     "127.0.0.1:0",
		HTTPAddr:       "127.0.0.1:0",
		MaxConnections: 1,
		Clients:        []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		HTTP: []config.HTTPRoute{{Host: "slow.test", Target: strings.TrimPrefix(slow.URL, "http://")}},
	})
	waitIdle(t, srv, "home", 2)
	base := "http://" + srv.HTTPAddr()

	firstDone := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		select {
		case <-firstDone:
		case <-time.After(3 * time.Second):
		}
		slow.Close()
	})
	go func() {
		defer close(firstDone)
		req, err := http.NewRequest(http.MethodGet, base+"/first", nil)
		if err != nil {
			return
		}
		req.Host = "slow.test"
		resp, err := newHTTPClient().Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not reach backend")
	}

	resp, body := doHostRequest(t, newHTTPClient(), base+"/second", "slow.test")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503, body = %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "too many connections") {
		t.Fatalf("body = %q, want 'too many connections'", body)
	}
}

func TestAuthFailureRateLimit(t *testing.T) {
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	t.Cleanup(func() { srv.authLim.noteSuccess("127.0.0.1") })

	for i := 0; i < authFailThreshold; i++ {
		conn, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := proto.WriteLine(conn, proto.FormatToken("wrong-token-xxxxxxxx")); err != nil {
			t.Fatal(err)
		}
		line, err := proto.ReadLine(conn)
		if err != nil || line != proto.FormatErr("unauthorized") {
			t.Fatalf("attempt %d: line = %q, err = %v", i, line, err)
		}
		_ = conn.Close()
	}

	conn, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := proto.WriteLine(conn, proto.FormatToken(testToken)); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadLine(conn); err == nil {
		t.Fatal("expected blocked source to be rejected without response")
	}
}

func TestOpenTunnelSkipsDeadPoolConn(t *testing.T) {
	echoAddr := startEchoServer(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	registerControl(t, srv.TunnelAddr(), testToken, config.Routes{
		TCP: []config.TCPRoute{{Listen: "127.0.0.1:0", Target: echoAddr}},
	})

	// 池底放一条 RST 死连接：SetLinger(0) 后 close 会发 RST 而非 FIN。
	dead, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	deadTCP := dead.(*net.TCPConn)
	if err := deadTCP.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	_ = dead.SetDeadline(time.Now().Add(2 * time.Second))
	if err := proto.WriteLine(dead, proto.FormatToken(testToken)); err != nil {
		t.Fatal(err)
	}
	if line, err := proto.ReadLine(dead); err != nil || line != proto.OKLine {
		t.Fatalf("dead auth = %q, err = %v", line, err)
	}
	_ = deadTCP.Close()
	time.Sleep(200 * time.Millisecond)

	// 活连接在死连接之后入池。
	alive, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer alive.Close()
	_ = alive.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteLine(alive, proto.FormatToken(testToken)); err != nil {
		t.Fatal(err)
	}
	if line, err := proto.ReadLine(alive); err != nil || line != proto.OKLine {
		t.Fatalf("alive auth = %q, err = %v", line, err)
	}
	go func() {
		line, err := proto.ReadLine(alive)
		if err != nil {
			return
		}
		network, target, ok := proto.ParseConnect(line)
		if !ok {
			return
		}
		local, err := net.DialTimeout(network, target, 2*time.Second)
		if err != nil {
			return
		}
		defer local.Close()
		copyBidirectional(alive, local)
	}()

	pub := waitTCPAddr(t, srv, "127.0.0.1:0")
	tcpRoundTrip(t, pub, "skipped-dead-conn")
}

func TestSessionReplaceFailureKeepsOldRoutes(t *testing.T) {
	echoAddr := startEchoServer(t)
	newTarget := startReplyServer(t, "new-target")
	occupied := freeAddr(t)
	blocker, err := net.Listen("tcp", occupied)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })

	listen := freeAddr(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	conn1 := registerControl(t, srv.TunnelAddr(), testToken, config.Routes{
		TCP: []config.TCPRoute{{Listen: listen, Target: echoAddr}},
	})

	// 手动扮演 client 数据连接：认证入池后等待 CONNECT 并转发到目标。
	servePoolConn := func() net.Conn {
		t.Helper()
		pc, err := net.DialTimeout("tcp", srv.TunnelAddr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := proto.WriteLine(pc, proto.FormatToken(testToken)); err != nil {
			t.Fatal(err)
		}
		if line, err := proto.ReadLine(pc); err != nil || line != proto.OKLine {
			t.Fatalf("pool conn auth = %q, err = %v", line, err)
		}
		_ = pc.SetDeadline(time.Time{})
		go func() {
			line, err := proto.ReadLine(pc)
			if err != nil {
				return
			}
			network, target, ok := proto.ParseConnect(line)
			if !ok {
				return
			}
			local, err := net.DialTimeout(network, target, 2*time.Second)
			if err != nil {
				_ = pc.Close()
				return
			}
			defer local.Close()
			copyBidirectional(pc, local)
		}()
		return pc
	}

	pc1 := servePoolConn()
	defer pc1.Close()

	pub := waitTCPAddr(t, srv, listen)
	tcpRoundTrip(t, pub, "before-replace")

	// 重新注册：复用旧 listen，但新增 listen 被无关进程占用，注册必须失败。
	line := rawRegister(t, srv.TunnelAddr(), testToken, config.Routes{
		TCP: []config.TCPRoute{
			{Listen: listen, Target: newTarget},
			{Listen: occupied, Target: newTarget},
		},
	})
	if !strings.HasPrefix(line, proto.ErrPrefix) {
		t.Fatalf("re-register with occupied port = %q, want ERR", line)
	}

	// 旧路由被恢复，仍然存活且仍指向原 target。
	pc2 := servePoolConn()
	defer pc2.Close()
	tcpRoundTrip(t, pub, "after-failed-replace")

	// 旧控制连接未被销毁，仍然响应心跳。
	if err := proto.WriteLine(conn1, proto.PingLine); err != nil {
		t.Fatalf("ping old control: %v", err)
	}
	if line, err := proto.ReadLine(conn1); err != nil || line != proto.OKLine {
		t.Fatalf("old control ping = %q, err = %v", line, err)
	}
}

func TestTCPLargeTransfer(t *testing.T) {
	echoAddr := startEchoServer(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)
	startClient(t, srv.TunnelAddr(), testToken, 2, config.Routes{
		TCP: []config.TCPRoute{{Listen: "127.0.0.1:0", Target: echoAddr}},
	})
	waitIdle(t, srv, "home", 2)

	pub := waitTCPAddr(t, srv, "127.0.0.1:0")
	payload := bytes.Repeat([]byte("large-transfer-payload-0123456789"), 64*1024)
	conn, err := net.DialTimeout("tcp", pub, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	go func() {
		_, _ = conn.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read large transfer: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("large transfer mismatch: got len=%d want len=%d", len(got), len(payload))
	}
}

func TestRegisterLargePayload(t *testing.T) {
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv := startServer(t, cfg)

	routes := config.Routes{}
	for i := 0; i < 300; i++ {
		routes.HTTP = append(routes.HTTP, config.HTTPRoute{
			Host:   fmt.Sprintf("host%03d.%s.test", i, strings.Repeat("x", 300)),
			Target: "127.0.0.1:3000",
		})
	}
	line := rawRegister(t, srv.TunnelAddr(), testToken, routes)
	if !strings.HasPrefix(line, proto.OKLine) {
		t.Fatalf("large register = %q, want OK", line)
	}
	srv.routesMu.RLock()
	n := len(srv.httpRoutes)
	srv.routesMu.RUnlock()
	if n != 300 {
		t.Fatalf("registered http routes = %d, want 300", n)
	}
}
