package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"
)

const (
	DefaultPoolSize       = 8
	DefaultMaxConnections = 1024
	MinTokenLength        = 16
)

type ServerConfig struct {
	TunnelAddr     string       `json:"tunnel_addr"`
	HTTPAddr       string       `json:"http_addr"`
	HTTPSAddr      string       `json:"https_addr"`
	MaxConnections int          `json:"max_connections"`
	Clients        []ClientSpec `json:"clients"`
}

type ClientSpec struct {
	ID            string      `json:"id"`
	Token         string      `json:"token"`
	AllowTCPPorts []PortRange `json:"allow_tcp_ports,omitempty"`
	AllowUDPPorts []PortRange `json:"allow_udp_ports,omitempty"`
	AllowHosts    []string    `json:"allow_hosts,omitempty"`
}

type PortRange struct {
	Start int
	End   int
}

func (p *PortRange) UnmarshalJSON(data []byte) error {
	raw := bytes.TrimSpace(data)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return errors.New("port range is empty")
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		return p.parseString(s)
	}
	var n int
	if err := json.Unmarshal(raw, &n); err != nil {
		return fmt.Errorf("port must be a number or range string: %w", err)
	}
	p.Start, p.End = n, n
	return nil
}

func (p *PortRange) parseString(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("port range is empty")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return fmt.Errorf("invalid port range %q", s)
		}
		start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return fmt.Errorf("invalid port range %q", s)
		}
		end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil {
			return fmt.Errorf("invalid port range %q", s)
		}
		p.Start, p.End = start, end
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("invalid port %q", s)
	}
	p.Start, p.End = n, n
	return nil
}

func (p PortRange) validate() error {
	if p.Start < 1 || p.Start > 65535 {
		return fmt.Errorf("port %d out of range 1-65535", p.Start)
	}
	if p.End < 1 || p.End > 65535 {
		return fmt.Errorf("port %d out of range 1-65535", p.End)
	}
	if p.End < p.Start {
		return fmt.Errorf("port range %d-%d has end before start", p.Start, p.End)
	}
	return nil
}

func (p PortRange) Contains(port int) bool {
	return port >= p.Start && port <= p.End
}

func (p PortRange) String() string {
	if p.Start == p.End {
		return strconv.Itoa(p.Start)
	}
	return fmt.Sprintf("%d-%d", p.Start, p.End)
}

type Routes struct {
	TCP   []TCPRoute   `json:"tcp,omitempty"`
	UDP   []UDPRoute   `json:"udp,omitempty"`
	HTTP  []HTTPRoute  `json:"http,omitempty"`
	HTTPS []HTTPSRoute `json:"https,omitempty"`
}

type TCPRoute struct {
	Listen string `json:"listen"`
	Target string `json:"target"`
}

type UDPRoute struct {
	Listen string `json:"listen"`
	Target string `json:"target"`
}

type HTTPRoute struct {
	Host                  string `json:"host"`
	Target                string `json:"target"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify,omitempty"`
	TLSCAFile             string `json:"tls_ca_file,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
}

type HTTPSRoute struct {
	Host   string `json:"host"`
	Target string `json:"target"`
}

type ClientConfig struct {
	Server   string `json:"server"`
	Token    string `json:"token"`
	PoolSize int    `json:"pool_size"`
	Routes
}

func ParseServer(data []byte) (*ServerConfig, error) {
	var cfg ServerConfig
	if err := decodeStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid server config: %w", err)
	}
	return &cfg, nil
}

func LoadServer(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	return ParseServer(data)
}

func LoadClient(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read client config: %w", err)
	}
	var cfg ClientConfig
	if err := decodeStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid client config: %w", err)
	}
	return &cfg, nil
}

func ParseRoutes(data []byte) (*Routes, error) {
	var routes Routes
	if err := decodeStrict(data, &routes); err != nil {
		return nil, fmt.Errorf("parse routes: %w", err)
	}
	if err := routes.Validate(); err != nil {
		return nil, fmt.Errorf("invalid routes: %w", err)
	}
	return &routes, nil
}

func decodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing data")
		}
		return err
	}
	return nil
}

func NormalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.ToLower(host)
}

func ParseHTTPTarget(raw string) (scheme, hostPort string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("empty target")
	}
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", "", fmt.Errorf("parse target %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", fmt.Errorf("unsupported target scheme %q", u.Scheme)
	}
	if u.Host == "" || !validHostPort(u.Host) {
		return "", "", fmt.Errorf("invalid target address %q", u.Host)
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return "", "", fmt.Errorf("target %q must not contain path, query, fragment or user info", raw)
	}
	return u.Scheme, u.Host, nil
}

func validHostPort(addr string) bool {
	if addr == "" || addr != strings.TrimSpace(addr) {
		return false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	if host != "" && strings.ContainsAny(host, " \t\r\n") {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return false
	}
	return true
}

func hostPortNumber(addr string) (int, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(port)
}

func normalizeRouteHost(host string) (string, error) {
	if strings.TrimSpace(host) == "" {
		return "", errors.New("host is empty")
	}
	if strings.ContainsAny(host, ":/\\ \t\r\n") {
		return "", fmt.Errorf("host %q must be a bare hostname", host)
	}
	if strings.Contains(host, "*") {
		return "", fmt.Errorf("host %q must not contain wildcard", host)
	}
	h := NormalizeHost(host)
	if h == "" {
		return "", errors.New("host is empty after normalization")
	}
	return h, nil
}

func normalizeAllowHost(pattern string) (string, error) {
	pattern = strings.TrimSpace(pattern)
	if strings.HasPrefix(pattern, "*.") {
		rest, err := normalizeRouteHost(pattern[2:])
		if err != nil {
			return "", err
		}
		return "*." + rest, nil
	}
	return normalizeRouteHost(pattern)
}

func hostAllowed(patterns []string, host string) bool {
	host = NormalizeHost(host)
	for _, pattern := range patterns {
		pattern = NormalizeHost(pattern)
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			if host != suffix && strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

func ValidateToken(token string) error {
	if token == "" {
		return errors.New("token is empty")
	}
	if strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return errors.New("token must not contain whitespace")
	}
	return nil
}

func (c *ServerConfig) Validate() error {
	if !validHostPort(c.TunnelAddr) {
		return fmt.Errorf("invalid tunnel_addr %q", c.TunnelAddr)
	}
	if c.HTTPAddr != "" && !validHostPort(c.HTTPAddr) {
		return fmt.Errorf("invalid http_addr %q", c.HTTPAddr)
	}
	if c.HTTPSAddr != "" && !validHostPort(c.HTTPSAddr) {
		return fmt.Errorf("invalid https_addr %q", c.HTTPSAddr)
	}
	if c.MaxConnections < 0 {
		return errors.New("max_connections must not be negative")
	}
	if len(c.Clients) == 0 {
		return errors.New("at least one client is required")
	}

	ids := make(map[string]struct{}, len(c.Clients))
	tokens := make(map[string]struct{}, len(c.Clients))
	for i, client := range c.Clients {
		if strings.TrimSpace(client.ID) == "" {
			return fmt.Errorf("clients[%d].id is empty", i)
		}
		if _, dup := ids[client.ID]; dup {
			return fmt.Errorf("duplicate client id %q", client.ID)
		}
		ids[client.ID] = struct{}{}

		if err := ValidateToken(client.Token); err != nil {
			return fmt.Errorf("clients[%d].token: %w", i, err)
		}
		if len(client.Token) < MinTokenLength {
			return fmt.Errorf("clients[%d].token: must be at least %d characters", i, MinTokenLength)
		}
		if _, dup := tokens[client.Token]; dup {
			return fmt.Errorf("duplicate client token (client %q)", client.ID)
		}
		tokens[client.Token] = struct{}{}

		for j, portRange := range client.AllowTCPPorts {
			if err := portRange.validate(); err != nil {
				return fmt.Errorf("clients[%d].allow_tcp_ports[%d]: %w", i, j, err)
			}
		}
		for j, portRange := range client.AllowUDPPorts {
			if err := portRange.validate(); err != nil {
				return fmt.Errorf("clients[%d].allow_udp_ports[%d]: %w", i, j, err)
			}
		}
		for j, host := range client.AllowHosts {
			normalized, err := normalizeAllowHost(host)
			if err != nil {
				return fmt.Errorf("clients[%d].allow_hosts[%d]: %w", i, j, err)
			}
			client.AllowHosts[j] = normalized
		}
	}
	return nil
}

func (r *Routes) Validate() error {
	if r == nil {
		return nil
	}
	tcpListens := make(map[string]struct{}, len(r.TCP))
	for i, route := range r.TCP {
		if !validHostPort(route.Listen) {
			return fmt.Errorf("tcp[%d].listen %q is invalid", i, route.Listen)
		}
		if !validHostPort(route.Target) {
			return fmt.Errorf("tcp[%d].target %q is invalid", i, route.Target)
		}
		if _, dup := tcpListens[route.Listen]; dup {
			return fmt.Errorf("duplicate tcp listen %q", route.Listen)
		}
		tcpListens[route.Listen] = struct{}{}
	}

	udpListens := make(map[string]struct{}, len(r.UDP))
	for i, route := range r.UDP {
		if !validHostPort(route.Listen) {
			return fmt.Errorf("udp[%d].listen %q is invalid", i, route.Listen)
		}
		if !validHostPort(route.Target) {
			return fmt.Errorf("udp[%d].target %q is invalid", i, route.Target)
		}
		if _, dup := udpListens[route.Listen]; dup {
			return fmt.Errorf("duplicate udp listen %q", route.Listen)
		}
		udpListens[route.Listen] = struct{}{}
	}

	httpHosts := make(map[string]struct{}, len(r.HTTP))
	for i, route := range r.HTTP {
		host, err := normalizeRouteHost(route.Host)
		if err != nil {
			return fmt.Errorf("http[%d].host: %w", i, err)
		}
		if _, dup := httpHosts[host]; dup {
			return fmt.Errorf("duplicate http host %q", host)
		}
		httpHosts[host] = struct{}{}
		scheme, _, err := ParseHTTPTarget(route.Target)
		if err != nil {
			return fmt.Errorf("http[%d].target: %w", i, err)
		}
		if route.TLSCAFile != "" {
			if scheme != "https" {
				return fmt.Errorf("http[%d].tls_ca_file requires an https target", i)
			}
			if strings.TrimSpace(route.TLSCAFile) == "" {
				return fmt.Errorf("http[%d].tls_ca_file is empty", i)
			}
		}
		if route.TLSServerName != "" {
			if scheme != "https" {
				return fmt.Errorf("http[%d].tls_server_name requires an https target", i)
			}
			serverName, err := normalizeRouteHost(route.TLSServerName)
			if err != nil {
				return fmt.Errorf("http[%d].tls_server_name: %w", i, err)
			}
			r.HTTP[i].TLSServerName = serverName
		}
	}

	httpsHosts := make(map[string]struct{}, len(r.HTTPS))
	for i, route := range r.HTTPS {
		host, err := normalizeRouteHost(route.Host)
		if err != nil {
			return fmt.Errorf("https[%d].host: %w", i, err)
		}
		if _, dup := httpsHosts[host]; dup {
			return fmt.Errorf("duplicate https host %q", host)
		}
		httpsHosts[host] = struct{}{}
		if !validHostPort(route.Target) {
			return fmt.Errorf("https[%d].target %q is invalid", i, route.Target)
		}
	}
	return nil
}

func (c ClientSpec) ValidateRoutes(routes *Routes) error {
	if routes == nil {
		return nil
	}
	if len(c.AllowTCPPorts) > 0 {
		for i, route := range routes.TCP {
			port, err := hostPortNumber(route.Listen)
			if err != nil {
				return fmt.Errorf("tcp[%d].listen: %w", i, err)
			}
			if !containsPort(c.AllowTCPPorts, port) {
				return fmt.Errorf("tcp[%d].listen %q: port %d is not allowed for client %q", i, route.Listen, port, c.ID)
			}
		}
	}
	if len(c.AllowUDPPorts) > 0 {
		for i, route := range routes.UDP {
			port, err := hostPortNumber(route.Listen)
			if err != nil {
				return fmt.Errorf("udp[%d].listen: %w", i, err)
			}
			if !containsPort(c.AllowUDPPorts, port) {
				return fmt.Errorf("udp[%d].listen %q: port %d is not allowed for client %q", i, route.Listen, port, c.ID)
			}
		}
	}
	if len(c.AllowHosts) > 0 {
		for i, route := range routes.HTTP {
			if !hostAllowed(c.AllowHosts, route.Host) {
				return fmt.Errorf("http[%d].host %q is not allowed for client %q", i, route.Host, c.ID)
			}
		}
		for i, route := range routes.HTTPS {
			if !hostAllowed(c.AllowHosts, route.Host) {
				return fmt.Errorf("https[%d].host %q is not allowed for client %q", i, route.Host, c.ID)
			}
		}
	}
	return nil
}

func containsPort(ranges []PortRange, port int) bool {
	for _, r := range ranges {
		if r.Contains(port) {
			return true
		}
	}
	return false
}

func (c *ClientConfig) Validate() error {
	if !validHostPort(c.Server) {
		return fmt.Errorf("invalid server address %q", c.Server)
	}
	if err := ValidateToken(c.Token); err != nil {
		return fmt.Errorf("token: %w", err)
	}
	if c.PoolSize < 0 {
		return errors.New("pool_size must not be negative")
	}
	if c.PoolSize == 0 {
		c.PoolSize = DefaultPoolSize
	}
	if err := c.Routes.Validate(); err != nil {
		return err
	}
	return nil
}
