package engine

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// deadUDPPort returns a UDP port on 127.0.0.1 that nothing listens on.
func deadUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

// startTCPDNSServer starts a local plain DNS server over TCP and returns its
// "tcp://127.0.0.1:port" URL.
func startTCPDNSServer(t *testing.T, answerIP string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		Listener: ln,
		NotifyStartedFunc: func() {
			close(ready)
		},
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.RecursionAvailable = true
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				q := r.Question[0]
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(answerIP).To4(),
				}}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		_ = srv.Shutdown()
		t.Fatal("dns TCP server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return "tcp://" + ln.Addr().String()
}

// startLocalDoH starts a local HTTPS DoH server with a self-signed certificate
// and returns its URL and a request counter. When failFirst is true the first
// request is answered with HTTP 503 so the client sees a transport failure.
func startLocalDoH(t *testing.T, answerIP string, failFirst bool) (string, *atomic.Int32) {
	t.Helper()
	cert := newLoopCert(t)
	var count atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		var buf []byte
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, dns.MaxMsgSize+1))
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			buf = body
		} else {
			raw := r.URL.Query().Get("dns")
			b, err := base64.RawURLEncoding.DecodeString(raw)
			if err != nil {
				http.Error(w, "bad dns param", http.StatusBadRequest)
				return
			}
			buf = b
		}
		n := count.Add(1)
		if failFirst && n == 1 {
			http.Error(w, "temporary failure", http.StatusServiceUnavailable)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(buf); err != nil {
			http.Error(w, "bad dns message", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.RecursionAvailable = true
		if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
			qq := q.Question[0]
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(answerIP).To4(),
			}}
		}
		wire, err := resp.Pack()
		if err != nil {
			http.Error(w, "cannot pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = false
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query", &count
}

func TestIsTCPCapableURL(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://dns.example/dns-query", true},
		{"tls://dns.example", true},
		{"dot://dns.example", true},
		{"tcp://1.1.1.1", true},
		{"h3://dns.example/dns-query", false},
		{"doh3://dns.example/dns-query", false},
		{"quic://dns.example", false},
		{"udp://1.1.1.1", false},
		{"1.1.1.1", false},
		{"sdns://abcdef", false},
	}
	for _, tc := range cases {
		if got := isTCPCapableURL(tc.url); got != tc.want {
			t.Errorf("isTCPCapableURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// A pool where DoQ and DoH3 point at dead UDP ports and a DoH (HTTPS/TCP)
// upstream works must resolve in fastest mode without an H3/QUIC error.
func TestFastestPoolSkipsFailedH3AndQuic(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.10"
	dohURL, _ := startLocalDoH(t, wantIP, false)
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("quic://127.0.0.1:%d,h3://127.0.0.1:%d/dns-query,%s", dead, dead, dohURL)
	if err := SetUpstreams(pool, "fastest", 1500, false, true); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "h3-fallback.test", dns.TypeA, 0x7101)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != wantIP {
		t.Fatalf("A = %s, want %s", got, wantIP)
	}
	st := parseStats(t)
	if st["allowed"] != 1 || st["errors"] != 0 {
		t.Fatalf("stats = %v, want allowed=1 errors=0", st)
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "ok" {
		t.Fatalf("log entry = %+v, want ok", entries)
	}
	if !strings.Contains(entries[0].Detail, "https://") {
		t.Fatalf("log detail = %q, want the working DoH URL", entries[0].Detail)
	}
}

// In fastest mode the first pass can fail for every upstream (here DoH returns
// HTTP 503 once and the UDP upstreams are dead). The TCP fallback pass must
// retry the DoH upstream and resolve the query.
func TestFastestPoolTCPFallbackAfterFirstPassFails(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.20"
	dohURL, count := startLocalDoH(t, wantIP, true)
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("h3://127.0.0.1:%d/dns-query,%s", dead, dohURL)
	if err := SetUpstreams(pool, "fastest", 1200, false, true); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "retry-tcp.test", dns.TypeA, 0x7102)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != wantIP {
		t.Fatalf("A = %s, want %s", got, wantIP)
	}
	if count.Load() < 2 {
		t.Fatalf("DoH server saw %d requests, want at least 2 (first pass + fallback)", count.Load())
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "ok" || !strings.Contains(entries[0].Detail, "https://") {
		t.Fatalf("log entry = %+v", entries)
	}
}

// Failover with a dead QUIC upstream and a working TCP DNS upstream must
// resolve through the TCP upstream.
func TestFailoverFallsBackToTCPUpstream(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.30"
	tcpURL := startTCPDNSServer(t, wantIP)
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("quic://127.0.0.1:%d,%s", dead, tcpURL)
	if err := SetUpstreams(pool, "failover", 700, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "failover-tcp.test", dns.TypeA, 0x7103)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != wantIP {
		t.Fatalf("A = %s, want %s", got, wantIP)
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "ok" || !strings.HasPrefix(entries[0].Detail, "tcp://") {
		t.Fatalf("log entry = %+v, want tcp:// detail", entries)
	}
}

// When every upstream fails, the query log must show one readable aggregated
// message, not only a raw H3/QUIC transport error.
func TestAllUpstreamsFailReadableError(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	dead := deadUDPPort(t)
	// Point bootstrap at a dead server so the plain fallback also fails.
	if err := SetQos(true, 2000, 0, 0, fmt.Sprintf("127.0.0.1:%d", dead), false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	pool := fmt.Sprintf("h3://127.0.0.1:%d/dns-query,quic://127.0.0.1:%d", dead, dead)
	if err := SetUpstreams(pool, "fastest", 300, false, true); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "all-dead.test", dns.TypeA, 0x7104)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	st := parseStats(t)
	if st["errors"] != 1 || st["allowed"] != 0 {
		t.Fatalf("stats = %v, want errors=1 allowed=0", st)
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "error" {
		t.Fatalf("log entries = %+v, want one error entry", entries)
	}
	if !strings.HasPrefix(entries[0].Detail, "adthink: all upstreams failed") {
		t.Fatalf("error detail = %q, want the aggregated prefix", entries[0].Detail)
	}
	if len(entries[0].Detail) > 400 {
		t.Fatalf("error detail too long (%d chars)", len(entries[0].Detail))
	}
}
