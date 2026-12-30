package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validServerConfig() *ServerConfig {
	return &ServerConfig{
		TunnelAddr: "127.0.0.1:7000",
		HTTPAddr:   "127.0.0.1:8080",
		HTTPSAddr:  "127.0.0.1:8443",
		Clients: []ClientSpec{
			{
				ID:            "home",
				Token:         "secret-token-123456789",
				AllowTCPPorts: []PortRange{{Start: 10022, End: 10022}},
				AllowUDPPorts: []PortRange{{Start: 10053, End: 10053}},
				AllowHosts:    []string{"App.Example.com", "tls.example.com"},
			},
		},
	}
}

func validRoutes() *Routes {
	return &Routes{
		TCP: []TCPRoute{{Listen: "127.0.0.1:10022", Target: "127.0.0.1:22"}},
		UDP: []UDPRoute{{Listen: "127.0.0.1:10053", Target: "127.0.0.1:53"}},
		HTTP: []HTTPRoute{
			{Host: "App.Example.com", Target: "127.0.0.1:3000"},
			{Host: "secure.example.com", Target: "https://127.0.0.1:8443", TLSInsecureSkipVerify: true},
		},
		HTTPS: []HTTPSRoute{{Host: "tls.example.com", Target: "127.0.0.1:9443"}},
	}
}

func TestServerValidateOK(t *testing.T) {
	cfg := validServerConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Clients[0].AllowHosts[0] != "app.example.com" {
		t.Fatalf("allow host not normalized: %q", cfg.Clients[0].AllowHosts[0])
	}
}

func TestServerValidateErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ServerConfig)
	}{
		{"empty tunnel addr", func(c *ServerConfig) { c.TunnelAddr = "" }},
		{"bad tunnel addr", func(c *ServerConfig) { c.TunnelAddr = "not-addr" }},
		{"bad http addr", func(c *ServerConfig) { c.HTTPAddr = "not-addr" }},
		{"bad https addr", func(c *ServerConfig) { c.HTTPSAddr = "not-addr" }},
		{"no clients", func(c *ServerConfig) { c.Clients = nil }},
		{"empty client id", func(c *ServerConfig) { c.Clients[0].ID = "" }},
		{"empty token", func(c *ServerConfig) { c.Clients[0].Token = "" }},
		{"short token", func(c *ServerConfig) { c.Clients[0].Token = "short" }},
		{"token whitespace", func(c *ServerConfig) { c.Clients[0].Token = "bad token" }},
		{"negative max connections", func(c *ServerConfig) { c.MaxConnections = -1 }},
		{"duplicate id", func(c *ServerConfig) {
			c.Clients = append(c.Clients, ClientSpec{ID: "home", Token: "other"})
		}},
		{"duplicate token", func(c *ServerConfig) {
			c.Clients = append(c.Clients, ClientSpec{ID: "other", Token: "secret"})
		}},
		{"bad allow tcp port zero", func(c *ServerConfig) {
			c.Clients[0].AllowTCPPorts = []PortRange{{Start: 0, End: 0}}
		}},
		{"bad allow udp port high", func(c *ServerConfig) {
			c.Clients[0].AllowUDPPorts = []PortRange{{Start: 70000, End: 70000}}
		}},
		{"inverted port range", func(c *ServerConfig) {
			c.Clients[0].AllowTCPPorts = []PortRange{{Start: 20010, End: 20000}}
		}},
		{"bad allow host", func(c *ServerConfig) { c.Clients[0].AllowHosts = []string{"bad host"} }},
		{"bad wildcard", func(c *ServerConfig) { c.Clients[0].AllowHosts = []string{"*example.com"} }},
		{"nested wildcard", func(c *ServerConfig) { c.Clients[0].AllowHosts = []string{"*.*.example.com"} }},
		{"wildcard empty suffix", func(c *ServerConfig) { c.Clients[0].AllowHosts = []string{"*."} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validServerConfig()
			tt.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}

func TestRoutesValidateOK(t *testing.T) {
	if err := validRoutes().Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRoutesValidateErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Routes)
		substr string
	}{
		{"bad tcp listen", func(r *Routes) { r.TCP[0].Listen = "localhost" }, "tcp[0].listen"},
		{"bad tcp target", func(r *Routes) { r.TCP[0].Target = "127.0.0.1" }, "tcp[0].target"},
		{"duplicate tcp listen", func(r *Routes) {
			r.TCP = append(r.TCP, TCPRoute{Listen: "127.0.0.1:10022", Target: "127.0.0.1:23"})
		}, "duplicate tcp listen"},
		{"bad udp listen", func(r *Routes) { r.UDP[0].Listen = "localhost" }, "udp[0].listen"},
		{"bad udp target", func(r *Routes) { r.UDP[0].Target = "127.0.0.1" }, "udp[0].target"},
		{"duplicate udp listen", func(r *Routes) {
			r.UDP = append(r.UDP, UDPRoute{Listen: "127.0.0.1:10053", Target: "127.0.0.1:54"})
		}, "duplicate udp listen"},
		{"empty http host", func(r *Routes) { r.HTTP[0].Host = "" }, "http[0].host"},
		{"http host with port", func(r *Routes) { r.HTTP[0].Host = "app.example.com:80" }, "http[0].host"},
		{"http host with path", func(r *Routes) { r.HTTP[0].Host = "app.example.com/x" }, "http[0].host"},
		{"duplicate http host case-insensitive", func(r *Routes) {
			r.HTTP = append(r.HTTP, HTTPRoute{Host: "app.example.com", Target: "127.0.0.1:3001"})
		}, "duplicate http host"},
		{"bad http target scheme", func(r *Routes) { r.HTTP[0].Target = "ftp://127.0.0.1:21" }, "http[0].target"},
		{"http target with path", func(r *Routes) { r.HTTP[0].Target = "127.0.0.1:3000/x" }, "http[0].target"},
		{"http target missing port", func(r *Routes) { r.HTTP[0].Target = "https://example.com" }, "http[0].target"},
		{"empty https host", func(r *Routes) { r.HTTPS[0].Host = "" }, "https[0].host"},
		{"duplicate https host", func(r *Routes) {
			r.HTTPS = append(r.HTTPS, HTTPSRoute{Host: "TLS.example.com", Target: "127.0.0.1:9444"})
		}, "duplicate https host"},
		{"bad https target", func(r *Routes) { r.HTTPS[0].Target = "127.0.0.1" }, "https[0].target"},
		{"wildcard route host", func(r *Routes) { r.HTTP[0].Host = "*.example.com" }, "http[0].host"},
		{"wildcard https route host", func(r *Routes) { r.HTTPS[0].Host = "*.example.com" }, "https[0].host"},
		{"tls_ca_file on http target", func(r *Routes) { r.HTTP[0].TLSCAFile = "ca.pem" }, "tls_ca_file"},
		{"tls_server_name on http target", func(r *Routes) { r.HTTP[0].TLSServerName = "secure.example.com" }, "tls_server_name"},
		{"bad tls_server_name", func(r *Routes) { r.HTTP[1].TLSServerName = "bad name" }, "tls_server_name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes := validRoutes()
			tt.mutate(routes)
			err := routes.Validate()
			if err == nil {
				t.Fatalf("expected validation error")
			}
			if tt.substr != "" && !strings.Contains(err.Error(), tt.substr) {
				t.Fatalf("error = %v, want substring %q", err, tt.substr)
			}
		})
	}
}

func TestClientSpecValidateRoutes(t *testing.T) {
	spec := ClientSpec{
		ID:            "home",
		Token:         "secret",
		AllowTCPPorts: []PortRange{{Start: 10022, End: 10022}},
		AllowUDPPorts: []PortRange{{Start: 10053, End: 10053}},
		AllowHosts:    []string{"app.example.com", "tls.example.com"},
	}
	if err := spec.ValidateRoutes(validRoutes()); err == nil {
		t.Fatalf("expected secure.example.com host to be rejected")
	}

	okRoutes := &Routes{
		TCP:   []TCPRoute{{Listen: "127.0.0.1:10022", Target: "127.0.0.1:22"}},
		UDP:   []UDPRoute{{Listen: "127.0.0.1:10053", Target: "127.0.0.1:53"}},
		HTTP:  []HTTPRoute{{Host: "APP.EXAMPLE.COM", Target: "127.0.0.1:3000"}},
		HTTPS: []HTTPSRoute{{Host: "TLS.example.com", Target: "127.0.0.1:9443"}},
	}
	if err := spec.ValidateRoutes(okRoutes); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	badTCP := &Routes{TCP: []TCPRoute{{Listen: "127.0.0.1:10023", Target: "127.0.0.1:22"}}}
	if err := spec.ValidateRoutes(badTCP); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("tcp policy error = %v", err)
	}
	badUDP := &Routes{UDP: []UDPRoute{{Listen: "127.0.0.1:10054", Target: "127.0.0.1:53"}}}
	if err := spec.ValidateRoutes(badUDP); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("udp policy error = %v", err)
	}
	badHTTP := &Routes{HTTP: []HTTPRoute{{Host: "evil.example.com", Target: "127.0.0.1:3000"}}}
	if err := spec.ValidateRoutes(badHTTP); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("http policy error = %v", err)
	}
	badHTTPS := &Routes{HTTPS: []HTTPSRoute{{Host: "evil.example.com", Target: "127.0.0.1:9443"}}}
	if err := spec.ValidateRoutes(badHTTPS); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("https policy error = %v", err)
	}

	unrestricted := ClientSpec{ID: "free", Token: "tok"}
	if err := unrestricted.ValidateRoutes(validRoutes()); err != nil {
		t.Fatalf("unrestricted policy should allow any route: %v", err)
	}

	ranged := ClientSpec{
		ID:            "ranged",
		Token:         "tok",
		AllowTCPPorts: []PortRange{{Start: 20000, End: 20010}},
		AllowUDPPorts: []PortRange{{Start: 30000, End: 30010}},
		AllowHosts:    []string{"*.sub.test", "exact.test"},
	}
	if err := ranged.ValidateRoutes(&Routes{
		TCP:   []TCPRoute{{Listen: "127.0.0.1:20005", Target: "127.0.0.1:22"}},
		UDP:   []UDPRoute{{Listen: "127.0.0.1:30010", Target: "127.0.0.1:53"}},
		HTTP:  []HTTPRoute{{Host: "api.sub.test", Target: "127.0.0.1:3000"}},
		HTTPS: []HTTPSRoute{{Host: "deep.api.sub.test", Target: "127.0.0.1:9443"}},
	}); err != nil {
		t.Fatalf("ranged/wildcard policy unexpected error: %v", err)
	}
	if err := ranged.ValidateRoutes(&Routes{TCP: []TCPRoute{{Listen: "127.0.0.1:20011", Target: "127.0.0.1:22"}}}); err == nil {
		t.Fatalf("expected port outside range to be rejected")
	}
	if err := ranged.ValidateRoutes(&Routes{HTTP: []HTTPRoute{{Host: "sub.test", Target: "127.0.0.1:3000"}}}); err == nil {
		t.Fatalf("wildcard must not allow apex domain")
	}
	if err := ranged.ValidateRoutes(&Routes{HTTP: []HTTPRoute{{Host: "evilsub.test", Target: "127.0.0.1:3000"}}}); err == nil {
		t.Fatalf("wildcard must not match suffix without dot boundary")
	}
}

func TestPortRangeJSON(t *testing.T) {
	cfg, err := ParseServer([]byte(`{
		"tunnel_addr": "127.0.0.1:7000",
		"clients": [{
			"id": "a",
			"token": "token-0123456789abcdef",
			"allow_tcp_ports": [10022, "20000-20010", "30000"],
			"allow_udp_ports": ["40000 - 40005"],
			"allow_hosts": ["*.Example.com"]
		}]
	}`))
	if err != nil {
		t.Fatalf("ParseServer: %v", err)
	}
	got := cfg.Clients[0].AllowTCPPorts
	want := []PortRange{{Start: 10022, End: 10022}, {Start: 20000, End: 20010}, {Start: 30000, End: 30000}}
	if len(got) != len(want) {
		t.Fatalf("ranges = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("range[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if cfg.Clients[0].AllowUDPPorts[0] != (PortRange{Start: 40000, End: 40005}) {
		t.Fatalf("udp range = %+v", cfg.Clients[0].AllowUDPPorts[0])
	}
	if cfg.Clients[0].AllowHosts[0] != "*.example.com" {
		t.Fatalf("wildcard host = %q", cfg.Clients[0].AllowHosts[0])
	}

	badJSON := []string{
		`{"tunnel_addr":":7000","clients":[{"id":"a","token":"t","allow_tcp_ports":["abc"]}]}`,
		`{"tunnel_addr":":7000","clients":[{"id":"a","token":"t","allow_tcp_ports":["1-2-3"]}]}`,
		`{"tunnel_addr":":7000","clients":[{"id":"a","token":"t","allow_tcp_ports":[null]}]}`,
		`{"tunnel_addr":":7000","clients":[{"id":"a","token":"t","allow_tcp_ports":[1.5]}]}`,
	}
	for _, data := range badJSON {
		if _, err := ParseServer([]byte(data)); err == nil {
			t.Fatalf("expected error for %s", data)
		}
	}
}

func TestClientValidate(t *testing.T) {
	cfg := &ClientConfig{
		Server:   "127.0.0.1:7000",
		Token:    "secret",
		Routes:   *validRoutes(),
		PoolSize: 0,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PoolSize != DefaultPoolSize {
		t.Fatalf("PoolSize = %d, want %d", cfg.PoolSize, DefaultPoolSize)
	}

	bad := []*ClientConfig{
		{Token: "secret"},
		{Server: "bad", Token: "secret"},
		{Server: "127.0.0.1:7000"},
		{Server: "127.0.0.1:7000", Token: "bad token"},
		{Server: "127.0.0.1:7000", Token: "secret", PoolSize: -1},
		{Server: "127.0.0.1:7000", Token: "secret", Routes: Routes{TCP: []TCPRoute{{Listen: "bad", Target: "127.0.0.1:22"}}}},
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestParseHTTPTarget(t *testing.T) {
	tests := []struct {
		raw      string
		scheme   string
		hostPort string
		wantErr  bool
	}{
		{"127.0.0.1:3000", "http", "127.0.0.1:3000", false},
		{"http://127.0.0.1:3000", "http", "127.0.0.1:3000", false},
		{"https://127.0.0.1:8443", "https", "127.0.0.1:8443", false},
		{"", "", "", true},
		{"127.0.0.1", "", "", true},
		{"http://127.0.0.1:99999", "", "", true},
		{"https://example.com", "", "", true},
		{"ftp://127.0.0.1:21", "", "", true},
		{"http://127.0.0.1:3000/path", "", "", true},
		{"http://127.0.0.1:3000/", "", "", true},
		{"http://127.0.0.1:3000?q=1", "", "", true},
		{"http://user:pass@127.0.0.1:3000", "", "", true},
	}
	for _, tt := range tests {
		scheme, hostPort, err := ParseHTTPTarget(tt.raw)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseHTTPTarget(%q): expected error, got %q %q", tt.raw, scheme, hostPort)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseHTTPTarget(%q): unexpected error: %v", tt.raw, err)
			continue
		}
		if scheme != tt.scheme || hostPort != tt.hostPort {
			t.Errorf("ParseHTTPTarget(%q) = %q %q, want %q %q", tt.raw, scheme, hostPort, tt.scheme, tt.hostPort)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := map[string]string{
		"App.Example.com:8080": "app.example.com",
		" APP.TEST ":           "app.test",
		"plain":                "plain",
		"[::1]:80":             "::1",
	}
	for in, want := range tests {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExampleConfigs(t *testing.T) {
	serverCfg, err := LoadServer(filepath.Join("..", "..", "server.example.json"))
	if err != nil {
		t.Fatalf("LoadServer example: %v", err)
	}
	clientCfg, err := LoadClient(filepath.Join("..", "..", "client.example.json"))
	if err != nil {
		t.Fatalf("LoadClient example: %v", err)
	}
	if len(serverCfg.Clients) != 1 {
		t.Fatalf("example clients = %d, want 1", len(serverCfg.Clients))
	}
	if clientCfg.Token != serverCfg.Clients[0].Token {
		t.Fatalf("example tokens mismatch: client=%q server=%q", clientCfg.Token, serverCfg.Clients[0].Token)
	}
	if err := serverCfg.Clients[0].ValidateRoutes(&clientCfg.Routes); err != nil {
		t.Fatalf("example client routes violate server policy: %v", err)
	}
}

func TestParseServerAndLoad(t *testing.T) {
	data := []byte(`{
		"tunnel_addr": "127.0.0.1:7000",
		"http_addr": "127.0.0.1:8080",
		"https_addr": "127.0.0.1:8443",
		"clients": [{
			"id": "a",
			"token": "token-0123456789abcdef",
			"allow_tcp_ports": [10022, "20000-20010"],
			"allow_hosts": ["A.Test", "*.Sub.Test"]
		}]
	}`)
	cfg, err := ParseServer(data)
	if err != nil {
		t.Fatalf("ParseServer: %v", err)
	}
	if cfg.Clients[0].ID != "a" || cfg.Clients[0].Token != "token-0123456789abcdef" || cfg.Clients[0].AllowTCPPorts[0] != (PortRange{Start: 10022, End: 10022}) ||
		cfg.Clients[0].AllowTCPPorts[1] != (PortRange{Start: 20000, End: 20010}) ||
		cfg.Clients[0].AllowHosts[0] != "a.test" || cfg.Clients[0].AllowHosts[1] != "*.sub.test" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	if _, err := ParseServer([]byte(`{"tunnel_addr":":7000","clients":[{"token":"tok"}]}`)); err == nil {
		t.Fatalf("expected missing id to be rejected")
	}
	if _, err := ParseServer([]byte(`{"tunnel_addr":":7000","clients":[{"id":"a","token":"duplicate-token-one-111"},{"id":"a","token":"duplicate-token-two-222"}]}`)); err == nil || !strings.Contains(err.Error(), "duplicate client id") {
		t.Fatalf("expected duplicate id error, got %v", err)
	}

	if _, err := ParseServer([]byte(`{"tunnel_addr":":7000","unknown":1,"clients":[]}`)); err == nil {
		t.Fatalf("expected unknown field error")
	}
	if _, err := ParseServer([]byte(`{`)); err == nil {
		t.Fatalf("expected JSON error")
	}
	if _, err := ParseServer([]byte(`{"tunnel_addr":":7000","clients":[]}`)); err == nil {
		t.Fatalf("expected validation error")
	}

	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(serverPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(serverPath); err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	if _, err := LoadServer(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatalf("expected missing file error")
	}

	clientPath := filepath.Join(dir, "client.json")
	clientData := []byte(`{
		"server": "127.0.0.1:7000",
		"token": "tok",
		"pool_size": 4,
		"tcp": [{"listen": "127.0.0.1:10022", "target": "127.0.0.1:22"}],
		"udp": [{"listen": "127.0.0.1:10053", "target": "127.0.0.1:53"}],
		"http": [{"host": "a.test", "target": "127.0.0.1:9000"}],
		"https": [{"host": "tls.test", "target": "127.0.0.1:9443"}]
	}`)
	if err := os.WriteFile(clientPath, clientData, 0o600); err != nil {
		t.Fatal(err)
	}
	clientCfg, err := LoadClient(clientPath)
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	if clientCfg.PoolSize != 4 || len(clientCfg.TCP) != 1 || len(clientCfg.UDP) != 1 || len(clientCfg.HTTP) != 1 || len(clientCfg.HTTPS) != 1 {
		t.Fatalf("unexpected client config: %+v", clientCfg)
	}
	if _, err := ParseRoutes([]byte(`{"tcp":[{"listen":"bad","target":"127.0.0.1:22"}]}`)); err == nil {
		t.Fatalf("expected invalid route error")
	}
	if _, err := ParseRoutes([]byte(`{"unknown":[]}`)); err == nil {
		t.Fatalf("expected unknown field error")
	}
}
