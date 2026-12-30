package tunnel

// 流量走线模拟：用真实 Server 逐模式跑一遍，打印每个阶段的连接与字节。
// 这是一次性演示文件，非回归测试。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"frp-lite/internal/config"
	"frp-lite/internal/proto"
)

func simBannerEchoServer(t *testing.T, banner string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := io.WriteString(c, banner); err != nil {
					return
				}
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func simDNSServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("answer:"), buf[:n]...)
			_, _ = conn.WriteToUDP(reply, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func TestFlowSimulation(t *testing.T) {
	// ---------- 四个内网后端 ----------
	sshBackend := simBannerEchoServer(t, "SSH-2.0-frp-lite-demo\r\n")
	dnsBackend := simDNSServer(t)
	webBackend := startHTTPServer(t, "web1")
	tlsCert, tlsCertPEM := generateTLSCert(t, "tls.test")
	tlsBackend := startTLSServer(t, tlsCert, "tls-backend")

	// ---------- server ----------
	tcpListen := freeAddr(t)
	udpListen := freeUDPListenerAddr(t)
	cfg := &config.ServerConfig{
		TunnelAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		HTTPSAddr:  "127.0.0.1:0",
		Clients:    []config.ClientSpec{{ID: "home", Token: testToken}},
	}
	srv, err := NewServer(cfg, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// ---------- 阶段 0：注册（控制连接） ----------
	t.Logf("═══ 阶段 0：控制连接 + 注册 ═══")
	t.Logf("client ──TCP──► server tunnel_addr=%s", srv.TunnelAddr())
	ctl, err := net.Dial("tcp", srv.TunnelAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	_ = ctl.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(ctl, proto.FormatControl(testToken)+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := proto.ReadLine(ctl)
	if err != nil || line != proto.OKLine {
		t.Fatalf("control auth = %q, err = %v", line, err)
	}
	t.Logf("client → server: %q", proto.FormatControl(testToken))
	t.Logf("server → client: %q", line)

	routes := config.Routes{
		TCP:   []config.TCPRoute{{Listen: tcpListen, Target: sshBackend}},
		UDP:   []config.UDPRoute{{Listen: udpListen, Target: dnsBackend}},
		HTTP:  []config.HTTPRoute{{Host: "app.test", Target: webBackend}},
		HTTPS: []config.HTTPSRoute{{Host: "tls.test", Target: tlsBackend}},
	}
	payload, _ := json.Marshal(routes)
	t.Logf("client → server: REGISTER %s", string(payload))
	if err := proto.WriteLineLimited(ctl, proto.FormatRegister(payload), proto.MaxRegisterBytes); err != nil {
		t.Fatal(err)
	}
	if line, err = proto.ReadLine(ctl); err != nil || line != proto.OKLine {
		t.Fatalf("register = %q, err = %v", line, err)
	}
	t.Logf("server → client: %q  (动态建 tcp/udp 监听 + http/https 路由)", line)

	// ---------- 手动扮演 client 数据连接 ----------
	dialDataConn := func(tag string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", srv.TunnelAddr())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, proto.FormatToken(testToken)+"\n"); err != nil {
			t.Fatal(err)
		}
		l, err := proto.ReadLine(c)
		if err != nil || l != proto.OKLine {
			t.Fatalf("data auth = %q, err = %v", l, err)
		}
		t.Logf("client worker ──%s 数据连接──► server: %q → 放入 idle 池", tag, proto.FormatToken(testToken))
		return c
	}
	serveAsWorker := func(c net.Conn) {
		go func() {
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			l, err := proto.ReadLine(c)
			if err != nil {
				return
			}
			network, target, ok := proto.ParseConnect(l)
			if !ok {
				return
			}
			t.Logf("server → client worker: %q  (从池中取走这条连接)", l)
			local, err := net.Dial(network, target)
			if err != nil {
				_ = c.Close()
				return
			}
			defer local.Close()
			copyBidirectional(c, local)
		}()
	}

	// ---------- 模式 1：TCP ----------
	t.Logf("")
	t.Logf("═══ 模式 1：TCP 端口映射（模拟 SSH）═══")
	dataTCP := dialDataConn("[TCP]")
	serveAsWorker(dataTCP)

	pubTCP := srv.TCPAddr(tcpListen)
	t.Logf("公网用户 ──TCP──► server 动态监听 %s", pubTCP)
	user, err := net.Dial("tcp", pubTCP)
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	_ = user.SetDeadline(time.Now().Add(5 * time.Second))
	banner := "SSH-2.0-frp-lite-demo\r\n"
	buf := make([]byte, len(banner))
	if _, err := io.ReadFull(user, buf); err != nil {
		t.Fatal(err)
	}
	t.Logf("公网用户 ← server ←[隧道裸字节]← worker ← 内网 %s: %q", sshBackend, buf)
	if _, err := io.WriteString(user, "whoami\n"); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, len("whoami\n"))
	if _, err := io.ReadFull(user, resp); err != nil {
		t.Fatal(err)
	}
	t.Logf("公网用户 → server →[隧道裸字节]→ worker → 内网 %s: %q → 回显 %q", sshBackend, "whoami\n", resp)

	// ---------- 模式 2：UDP ----------
	t.Logf("")
	t.Logf("═══ 模式 2：UDP 端口映射（模拟 DNS）═══")
	dataUDP := dialDataConn("[UDP]")
	go func() {
		_ = dataUDP.SetDeadline(time.Now().Add(15 * time.Second))
		l, err := proto.ReadLine(dataUDP)
		if err != nil {
			return
		}
		network, target, ok := proto.ParseConnect(l)
		if !ok {
			return
		}
		t.Logf("server → client worker: %q  (每个公网源地址一条会话)", l)
		local, err := net.Dial(network, target)
		if err != nil {
			_ = dataUDP.Close()
			return
		}
		go func() {
			defer local.Close()
			defer dataUDP.Close()
			for {
				var hdr [2]byte
				if _, err := io.ReadFull(dataUDP, hdr[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(hdr[:])
				pkt := make([]byte, n)
				if _, err := io.ReadFull(dataUDP, pkt); err != nil {
					return
				}
				t.Logf("server → worker: [%02x %02x] + %q  (2 字节大端长度前缀帧)", hdr[0], hdr[1], pkt)
				_, _ = local.Write(pkt)
			}
		}()
		go func() {
			defer local.Close()
			defer dataUDP.Close()
			b := make([]byte, proto.MaxPacketBytes)
			for {
				n, err := local.Read(b)
				if err != nil {
					return
				}
				if err := proto.WritePacket(dataUDP, b[:n]); err != nil {
					return
				}
			}
		}()
	}()

	udpCli, err := net.Dial("udp", srv.UDPAddr(udpListen))
	if err != nil {
		t.Fatal(err)
	}
	defer udpCli.Close()
	_ = udpCli.SetDeadline(time.Now().Add(5 * time.Second))
	query := "query?example.com"
	t.Logf("公网用户 ──UDP──► server 动态监听 %s: %q", udpListen, query)
	if _, err := udpCli.Write([]byte(query)); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 1024)
	n, err := udpCli.Read(ubuf)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("公网用户 ← server(按源地址回写) ← worker ← 内网 %s: %q", dnsBackend, ubuf[:n])

	// ---------- 模式 3：HTTP ----------
	t.Logf("")
	t.Logf("═══ 模式 3：HTTP 反向代理（按 Host 路由）═══")
	serveAsWorker(dialDataConn("[HTTP]"))

	browser := newHTTPClient()
	base := "http://" + srv.HTTPAddr()
	t.Logf("浏览器 ──HTTP──► server http_addr=%s: GET /api?x=1  Host: app.test", srv.HTTPAddr())
	req1, _ := http.NewRequest(http.MethodGet, base+"/api?x=1", nil)
	req1.Host = "app.test"
	resp1, err := browser.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	t.Logf("server: httpRoutes[\"app.test\"] → ReverseProxy → CONNECT tcp %s → 隧道 → worker → 内网 %s", webBackend, webBackend)
	t.Logf("浏览器 ← %s: %s", resp1.Status, strings.TrimSpace(string(body1)))

	req2, _ := http.NewRequest(http.MethodGet, base+"/api2", nil)
	req2.Host = "app.test"
	resp2, err := browser.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	t.Logf("浏览器 ← 第二次请求 %s: %s  (transport keep-alive 复用同一条隧道连接，未再发 CONNECT)", resp2.Status, strings.TrimSpace(string(body2)))

	// ---------- 模式 4：HTTPS SNI 透传 ----------
	t.Logf("")
	t.Logf("═══ 模式 4：HTTPS SNI 透传 ═══")
	serveAsWorker(dialDataConn("[HTTPS]"))

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(tlsCertPEM) {
		t.Fatal("bad pem")
	}
	httpsAddr := srv.HTTPSAddr()
	t.Logf("浏览器 ──TCP──► server https_addr=%s: TLS ClientHello (SNI=tls.test)", httpsAddr)
	t.Logf("server: readClientHello 偷看 SNI → httpsRoutes[\"tls.test\"] → 原样转发 ClientHello → 隧道 → worker → 内网 %s", tlsBackend)
	browserTLS := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", httpsAddr)
			},
			TLSClientConfig: &tls.Config{ServerName: "tls.test", RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	resp3, err := browserTLS.Get("https://tls.test/passthrough?y=2")
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	t.Logf("浏览器 ← 端到端 TLS 解密 %s: %s", resp3.Status, strings.TrimSpace(string(body3)))
	t.Logf("(server 全程只见密文字节，证书在内网 %s 上，server 无证书)", tlsBackend)

	// ---------- 池状态 ----------
	t.Logf("")
	t.Logf("═══ 池状态 ═══")
	t.Logf("server 端 home 池剩余 idle 数据连接: %d (已消耗: TCP×1 UDP×1 HTTP×1 HTTPS×1)", srv.IdleCount("home"))
	fmt.Print()
}
