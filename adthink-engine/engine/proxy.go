// Adthink Engine: anti-censorship outbound proxy for DNS upstreams (beta).
//
// AdGuard dnsproxy v0.87.1 has no outbound proxy option, so this file adds a
// small SOCKS5 / HTTP CONNECT dialer and proxy-backed upstreams for DoH, DoT
// and DNS over TCP. UDP based upstreams cannot use a TCP proxy and are skipped
// while a proxy is set.
package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

const (
	defaultSocks5Port = "1080"
	defaultHTTPPort   = "8080"
	proxyDialTimeout  = 10 * time.Second
	maxDNSMessageSize = 65535
)

var (
	proxyMu   sync.RWMutex
	proxyConf *proxyConfig
)

// SetProxy sets or clears the outbound proxy used for DNS upstreams created by
// SetUpstreams. An empty proxyURL turns the proxy off.
//
// Supported forms:
//   - socks5://[user:pass@]host[:port] (also socks://, default port 1080)
//   - http://[user:pass@]host[:port] (HTTP CONNECT, default port 8080)
//   - bare host:port is treated as socks5://
//
// Call SetUpstreams after SetProxy to apply the proxy to the upstream pool.
func SetProxy(proxyURL string) error {
	p, err := parseProxyConfig(proxyURL)
	if err != nil {
		return err
	}
	proxyMu.Lock()
	proxyConf = p
	proxyMu.Unlock()
	return nil
}

func currentProxy() *proxyConfig {
	proxyMu.RLock()
	defer proxyMu.RUnlock()
	return proxyConf
}

func clearProxyForTest() {
	proxyMu.Lock()
	proxyConf = nil
	proxyMu.Unlock()
}

type proxyConfig struct {
	raw    string
	scheme string // "socks5" or "http"
	addr   string // host:port of the proxy
	user   string
	pass   string
}

func parseProxyConfig(raw string) (*proxyConfig, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "://") {
		s = "socks5://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("adthink: invalid proxy URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks", "socks5":
		scheme = "socks5"
	case "http":
		scheme = "http"
	default:
		return nil, fmt.Errorf("adthink: proxy %q: use socks5:// or http://", raw)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("adthink: proxy %q has no host", raw)
	}
	port := u.Port()
	if port == "" {
		if scheme == "socks5" {
			port = defaultSocks5Port
		} else {
			port = defaultHTTPPort
		}
	}
	if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("adthink: proxy %q has an invalid port", raw)
	}
	if strings.ContainsAny(host, " \t\r\n/") {
		return nil, fmt.Errorf("adthink: proxy %q has an invalid host", raw)
	}
	out := &proxyConfig{
		raw:    strings.TrimSpace(raw),
		scheme: scheme,
		addr:   net.JoinHostPort(host, port),
	}
	if u.User != nil {
		out.user = u.User.Username()
		out.pass, _ = u.User.Password()
	}
	return out, nil
}

// ctxConn closes the connection when the dial context is cancelled.
type ctxConn struct {
	net.Conn
	stop func() bool
}

func (c *ctxConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}

// dial connects to hostport through the proxy. The target host name is passed
// to the proxy unresolved where the proxy protocol allows it.
func (p *proxyConfig) dial(ctx context.Context, hostport string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		return nil, fmt.Errorf("adthink: bad proxy target %q", hostport)
	}
	d := &net.Dialer{Timeout: proxyDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("adthink: proxy %s: %w", p.addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(proxyDialTimeout))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	var herr error
	if p.scheme == "socks5" {
		herr = p.socks5Connect(conn, hostport)
	} else {
		herr = p.httpConnect(conn, hostport)
	}
	if herr != nil {
		stop()
		_ = conn.Close()
		return nil, herr
	}
	_ = conn.SetDeadline(time.Time{})
	return &ctxConn{Conn: conn, stop: stop}, nil
}

func (p *proxyConfig) socks5Connect(conn net.Conn, hostport string) error {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("adthink: bad proxy target %q", hostport)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("adthink: bad proxy target port in %q", hostport)
	}

	methods := []byte{0x00}
	if p.user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("adthink: socks5 greeting: %w", err)
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fmt.Errorf("adthink: socks5 greeting reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return errors.New("adthink: proxy is not a SOCKS5 server")
	}
	switch hdr[1] {
	case 0x00:
	case 0x02:
		if p.user == "" {
			return errors.New("adthink: SOCKS5 proxy wants a user name and password")
		}
		if len(p.user) > 255 || len(p.pass) > 255 {
			return errors.New("adthink: SOCKS5 user name or password is too long")
		}
		auth := []byte{0x01, byte(len(p.user))}
		auth = append(auth, []byte(p.user)...)
		auth = append(auth, byte(len(p.pass)))
		auth = append(auth, []byte(p.pass)...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("adthink: socks5 auth: %w", err)
		}
		resp := make([]byte, 2)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return fmt.Errorf("adthink: socks5 auth reply: %w", err)
		}
		if resp[1] != 0x00 {
			return errors.New("adthink: SOCKS5 proxy rejected the login")
		}
	default:
		return errors.New("adthink: SOCKS5 proxy offered no supported login method")
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("adthink: bad proxy target host %q", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("adthink: socks5 connect: %w", err)
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return fmt.Errorf("adthink: socks5 connect reply: %w", err)
	}
	if rep[0] != 0x05 {
		return errors.New("adthink: invalid SOCKS5 reply")
	}
	if rep[1] != 0x00 {
		return fmt.Errorf("adthink: SOCKS5 proxy could not connect (code %d)", rep[1])
	}
	// Consume the bound address and port.
	switch rep[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return err
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return err
		}
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, make([]byte, int(lb[0])+2)); err != nil {
			return err
		}
	default:
		return errors.New("adthink: invalid SOCKS5 reply address type")
	}
	return nil
}

func (p *proxyConfig) httpConnect(conn net.Conn, hostport string) error {
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(hostport)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(hostport)
	sb.WriteString("\r\n")
	if p.user != "" {
		cred := base64Encode(p.user + ":" + p.pass)
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return fmt.Errorf("adthink: http proxy connect: %w", err)
	}
	// Read the header byte by byte so no tunnel data is consumed.
	var head []byte
	one := make([]byte, 1)
	for len(head) < 16384 {
		if _, err := io.ReadFull(conn, one); err != nil {
			return fmt.Errorf("adthink: http proxy reply: %w", err)
		}
		head = append(head, one[0])
		if len(head) >= 4 && string(head[len(head)-4:]) == "\r\n\r\n" {
			break
		}
	}
	line := string(head)
	if !strings.HasSuffix(line, "\r\n\r\n") {
		return errors.New("adthink: http proxy reply is too large")
	}
	statusLine := strings.SplitN(line, "\r\n", 2)[0]
	parts := strings.Fields(statusLine)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return errors.New("adthink: http proxy sent an invalid reply")
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return errors.New("adthink: http proxy sent an invalid status code")
	}
	if code < 200 || code > 299 {
		return fmt.Errorf("adthink: http proxy CONNECT failed with status %d", code)
	}
	return nil
}

func base64Encode(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	src := []byte(s)
	var out strings.Builder
	for i := 0; i < len(src); i += 3 {
		var b [3]byte
		n := copy(b[:], src[i:])
		out.WriteByte(alphabet[b[0]>>2])
		out.WriteByte(alphabet[(b[0]&0x03)<<4|b[1]>>4])
		if n > 1 {
			out.WriteByte(alphabet[(b[1]&0x0f)<<2|b[2]>>6])
		} else {
			out.WriteByte('=')
		}
		if n > 2 {
			out.WriteByte(alphabet[b[2]&0x3f])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

// proxyUpstream is a dnsproxy upstream that reaches a DoH, DoT or TCP DNS
// server through a SOCKS5 or HTTP CONNECT proxy.
type proxyUpstream struct {
	addr     string // original (normalized) URL
	scheme   string // "https", "tls" or "tcp"
	host     string // target host name (TLS ServerName)
	hostport string // target host:port
	urlPath  string // DoH URL path (+ query), when scheme is https
	proxy    *proxyConfig
	insecure bool
	timeout  time.Duration
	client   *http.Client
}

var _ upstream.Upstream = (*proxyUpstream)(nil)

// newProxyUpstream builds a proxy-backed upstream from a normalized URL.
// It returns false when the scheme cannot go through a TCP proxy.
func newProxyUpstream(addr string, proxy *proxyConfig, timeout time.Duration, insecure bool) (upstream.Upstream, bool) {
	u, err := url.Parse(addr)
	if err != nil || proxy == nil {
		return nil, false
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, false
	}
	pu := &proxyUpstream{
		addr:     addr,
		scheme:   scheme,
		host:     host,
		proxy:    proxy,
		insecure: insecure,
		timeout:  timeout,
	}
	switch scheme {
	case "https":
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if !validPort(port) {
			return nil, false
		}
		pu.hostport = net.JoinHostPort(host, port)
		path := u.RequestURI()
		if path == "" || path == "/" {
			path = "/dns-query"
		}
		pu.urlPath = path
		pu.client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         func(ctx context.Context, network, _ string) (net.Conn, error) { return proxy.dial(ctx, pu.hostport) },
				TLSClientConfig:     &tls.Config{ServerName: host, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: timeout,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        4,
				IdleConnTimeout:     60 * time.Second,
			},
		}
		return pu, true
	case "tls", "tcp":
		port := u.Port()
		if port == "" {
			if scheme == "tls" {
				port = "853"
			} else {
				port = "53"
			}
		}
		if !validPort(port) {
			return nil, false
		}
		pu.hostport = net.JoinHostPort(host, port)
		return pu, true
	default:
		// udp://, quic://, h3://, sdns:// and unknown schemes cannot use a TCP proxy.
		return nil, false
	}
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func (u *proxyUpstream) Address() string {
	return u.addr
}

func (u *proxyUpstream) Close() error {
	if u.client != nil {
		if tr, ok := u.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	return nil
}

func (u *proxyUpstream) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if req == nil {
		return nil, errors.New("adthink: nil DNS request")
	}
	switch u.scheme {
	case "https":
		return u.exchangeDoH(ctx, req)
	case "tls":
		return u.exchangeStream(ctx, req, true)
	case "tcp":
		return u.exchangeStream(ctx, req, false)
	default:
		return nil, fmt.Errorf("adthink: unsupported proxy upstream scheme %q", u.scheme)
	}
}

func (u *proxyUpstream) exchangeDoH(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	packed, err := req.Pack()
	if err != nil {
		return nil, err
	}
	target := "https://" + u.hostport + u.urlPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")
	httpResp, err := u.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		return nil, fmt.Errorf("adthink: DoH upstream %s returned HTTP %d", u.hostport, httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxDNSMessageSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDNSMessageSize {
		return nil, errors.New("adthink: DoH response is too large")
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, err
	}
	return resp, nil
}

func (u *proxyUpstream) exchangeStream(ctx context.Context, req *dns.Msg, useTLS bool) (*dns.Msg, error) {
	conn, err := u.proxy.dial(ctx, u.hostport)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(u.timeout))
	}
	if useTLS {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         u.host,
			InsecureSkipVerify: u.insecure,
			MinVersion:         tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tlsConn
	}
	packed, err := req.Pack()
	if err != nil {
		return nil, err
	}
	if len(packed) > maxDNSMessageSize {
		return nil, errors.New("adthink: DNS request is too large for DNS over TCP")
	}
	frame := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
	copy(frame[2:], packed)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return nil, errors.New("adthink: empty DNS over TCP response")
	}
	respBuf := make([]byte, n)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		return nil, err
	}
	return resp, nil
}
