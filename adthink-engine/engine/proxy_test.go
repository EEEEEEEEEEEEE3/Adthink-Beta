package engine

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const proxyTestAnswerIP = "203.0.113.9"

func startProxyTestDNSServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns tcp: %v", err)
	}
	srv := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.RecursionAvailable = true
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(proxyTestAnswerIP).To4(),
				}}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		_ = ln.Close()
		t.Fatal("dns tcp test server did not start")
	}
	return ln.Addr().String(), func() { _ = srv.Shutdown() }
}

// startProxyTestSocks5 runs a tiny no-auth SOCKS5 CONNECT server for tests.
func startProxyTestSocks5(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleProxyTestSocks5(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleProxyTestSocks5(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

// startProxyTestHTTP runs a tiny HTTP CONNECT proxy server for tests.
func startProxyTestHTTP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http proxy: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleProxyTestHTTP(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleProxyTestHTTP(c net.Conn) {
	defer c.Close()
	var head []byte
	one := make([]byte, 1)
	for len(head) < 16384 {
		if _, err := io.ReadFull(c, one); err != nil {
			return
		}
		head = append(head, one[0])
		if len(head) >= 4 && string(head[len(head)-4:]) == "\r\n\r\n" {
			break
		}
	}
	line := strings.SplitN(string(head), "\r\n", 2)[0]
	parts := strings.Fields(line)
	if len(parts) < 2 || parts[0] != "CONNECT" {
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	target, err := net.Dial("tcp", parts[1])
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer target.Close()
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

func TestParseProxyConfig(t *testing.T) {
	if p, err := parseProxyConfig("   "); err != nil || p != nil {
		t.Fatalf("empty proxy: got %v, %v", p, err)
	}
	cases := []struct {
		in     string
		scheme string
		addr   string
		user   string
		pass   string
	}{
		{"socks5://127.0.0.1:9050", "socks5", "127.0.0.1:9050", "", ""},
		{"socks://orbot.local", "socks5", "orbot.local:1080", "", ""},
		{"socks5://alice:secret@127.0.0.1:9050", "socks5", "127.0.0.1:9050", "alice", "secret"},
		{"http://127.0.0.1:8118", "http", "127.0.0.1:8118", "", ""},
		{"http://proxy.example", "http", "proxy.example:8080", "", ""},
		{"127.0.0.1:9050", "socks5", "127.0.0.1:9050", "", ""},
		{"[::1]:1080", "socks5", "[::1]:1080", "", ""},
	}
	for _, tc := range cases {
		p, err := parseProxyConfig(tc.in)
		if err != nil {
			t.Fatalf("parseProxyConfig(%q): %v", tc.in, err)
		}
		if p.scheme != tc.scheme || p.addr != tc.addr || p.user != tc.user || p.pass != tc.pass {
			t.Fatalf("parseProxyConfig(%q) = %+v, want scheme=%s addr=%s user=%s", tc.in, p, tc.scheme, tc.addr, tc.user)
		}
	}
	for _, bad := range []string{"ftp://127.0.0.1:21", "https://proxy.example:443", "socks5://", "http://host:99999", "socks5://host:abc"} {
		if _, err := parseProxyConfig(bad); err == nil {
			t.Fatalf("parseProxyConfig(%q): expected an error", bad)
		}
	}
}

func TestProxyTCPUpstreamThroughSOCKS5(t *testing.T) {
	resetStateForTest()
	defer resetStateForTest()
	dnsAddr, stopDNS := startProxyTestDNSServer(t)
	defer stopDNS()
	socksAddr, stopSocks := startProxyTestSocks5(t)
	defer stopSocks()

	if err := SetProxy("socks5://" + socksAddr); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	// UDP/QUIC entries are skipped; the TCP entry goes through the proxy.
	if err := SetUpstreams("quic://example.com, h3://example.com/dns-query, tcp://"+dnsAddr, "failover", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams through proxy: %v", err)
	}
	cfg := currentConfig()
	if len(cfg.ups) != 1 {
		t.Fatalf("want 1 proxy upstream, got %d", len(cfg.ups))
	}
	if cfg.urls[0] != "tcp://"+dnsAddr {
		t.Fatalf("want kept tcp url, got %v", cfg.urls)
	}

	req := new(dns.Msg)
	req.SetQuestion("proxy.test.", dns.TypeA)
	resp, detail, err := cfg.exchange(context.Background(), req)
	if err != nil {
		t.Fatalf("exchange through SOCKS5: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.A.String() != proxyTestAnswerIP {
		t.Fatalf("want A %s, got %v", proxyTestAnswerIP, resp.Answer)
	}
	if detail != "tcp://"+dnsAddr {
		t.Fatalf("want detail to name the upstream, got %q", detail)
	}

	// Full query path (TUN query -> processQuery -> proxy upstream).
	packed, err := req.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	out := processQuery(context.Background(), packed)
	if out == nil {
		t.Fatal("processQuery returned nil")
	}
	got := new(dns.Msg)
	if err := got.Unpack(out); err != nil {
		t.Fatalf("unpack processQuery response: %v", err)
	}
	if len(got.Answer) != 1 {
		t.Fatalf("processQuery: want 1 answer, got %d (rcode=%d)", len(got.Answer), got.Rcode)
	}
	if ga, ok := got.Answer[0].(*dns.A); !ok || ga.A.String() != proxyTestAnswerIP {
		t.Fatalf("processQuery: want A %s, got %v", proxyTestAnswerIP, got.Answer)
	}
}

func TestProxyTCPUpstreamThroughHTTPConnect(t *testing.T) {
	resetStateForTest()
	defer resetStateForTest()
	dnsAddr, stopDNS := startProxyTestDNSServer(t)
	defer stopDNS()
	httpAddr, stopHTTP := startProxyTestHTTP(t)
	defer stopHTTP()

	if err := SetProxy("http://" + httpAddr); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if err := SetUpstreams("tcp://"+dnsAddr, "fastest", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams through HTTP proxy: %v", err)
	}
	req := new(dns.Msg)
	req.SetQuestion("http-proxy.test.", dns.TypeA)
	resp, _, err := currentConfig().exchange(context.Background(), req)
	if err != nil {
		t.Fatalf("exchange through HTTP CONNECT: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != proxyTestAnswerIP {
		t.Fatalf("want A %s, got %v", proxyTestAnswerIP, resp.Answer)
	}
}

func TestProxySkipsUDPOnlyPool(t *testing.T) {
	resetStateForTest()
	defer resetStateForTest()

	if err := SetProxy("http://127.0.0.1:8118"); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	err := SetUpstreams("udp://1.1.1.1, quic://dns.adguard-dns.com, h3://dns.adguard-dns.com/dns-query, sdns://AQcAAAAAAAAAAAAQMi5kbnNjcnlwdC1jZXJ0Lg", "fastest", 1000, false, false)
	if err == nil || !strings.Contains(err.Error(), "proxy mode supports") {
		t.Fatalf("want proxy mode error, got %v", err)
	}

	// Turning the proxy off restores the normal dnsproxy upstream path.
	if err := SetProxy(""); err != nil {
		t.Fatalf("clear proxy: %v", err)
	}
	if err := SetUpstreams("udp://1.1.1.1:53", "fastest", 1000, false, false); err != nil {
		t.Fatalf("udp without proxy: %v", err)
	}
	if cfg := currentConfig(); len(cfg.ups) != 1 {
		t.Fatalf("want 1 plain upstream, got %d", len(cfg.ups))
	}
}

func TestNewProxyUpstreamSchemes(t *testing.T) {
	proxy, err := parseProxyConfig("socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("parse proxy: %v", err)
	}
	for _, good := range []string{
		"https://dns.adguard-dns.com/dns-query",
		"https://dns.google:8443/dns-query",
		"tls://cloudflare-dns.com",
		"tls://1.1.1.1:853",
		"tcp://9.9.9.9",
	} {
		if _, ok := newProxyUpstream(good, proxy, time.Second, false); !ok {
			t.Fatalf("newProxyUpstream(%q): want supported", good)
		}
	}
	for _, bad := range []string{
		"udp://1.1.1.1",
		"quic://dns.adguard-dns.com",
		"h3://dns.adguard-dns.com/dns-query",
		"sdns://AQcAAAAAAAAAAAAQMi5kbnNjcnlwdC1jZXJ0Lg",
		"tcp://1.1.1.1:99999",
	} {
		if _, ok := newProxyUpstream(bad, proxy, time.Second, false); ok {
			t.Fatalf("newProxyUpstream(%q): want skipped", bad)
		}
	}
	// A DoH upstream created through the proxy parses host, port and path.
	u, ok := newProxyUpstream("https://dns.example:8443/custom-query", proxy, 2*time.Second, true)
	if !ok {
		t.Fatal("want DoH proxy upstream")
	}
	pu := u.(*proxyUpstream)
	if pu.host != "dns.example" || pu.hostport != "dns.example:8443" || pu.urlPath != "/custom-query" || !pu.insecure {
		t.Fatalf("unexpected DoH proxy upstream: %+v", pu)
	}
	addr := pu.Address()
	if addr != "https://dns.example:8443/custom-query" {
		t.Fatalf("unexpected Address(): %q", addr)
	}
}
