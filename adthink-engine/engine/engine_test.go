package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startUDPServer starts a local plain-DNS UDP server and returns its
// "udp://127.0.0.1:port" URL. A queries get answerIP; AAAA queries get
// 2001:db8::1.
func startUDPServer(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc,
		NotifyStartedFunc: func() {
			close(ready)
		},
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.RecursionAvailable = true
			if len(r.Question) > 0 {
				q := r.Question[0]
				switch q.Qtype {
				case dns.TypeA:
					resp.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(answerIP).To4(),
					}}
				case dns.TypeAAAA:
					resp.Answer = []dns.RR{&dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
						AAAA: net.ParseIP("2001:db8::1"),
					}}
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		_ = srv.Shutdown()
		t.Fatal("dns UDP server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return "udp://" + pc.LocalAddr().String()
}

func queryWire(t *testing.T, name string, qtype uint16, id uint16) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = id
	b, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return b
}

func unpackResp(t *testing.T, wire []byte) *dns.Msg {
	t.Helper()
	if wire == nil {
		t.Fatal("nil response")
	}
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	return m
}

func mustProcess(t *testing.T, name string, qtype uint16, id uint16) *dns.Msg {
	t.Helper()
	return unpackResp(t, processQuery(context.Background(), queryWire(t, name, qtype, id)))
}

func firstA(t *testing.T, resp *dns.Msg) string {
	t.Helper()
	if len(resp.Answer) == 0 {
		t.Fatalf("no answer in response: %v", resp)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.A", resp.Answer[0])
	}
	return a.A.String()
}

func parseStats(t *testing.T) map[string]float64 {
	t.Helper()
	var m map[string]float64
	if err := json.Unmarshal([]byte(StatsJson()), &m); err != nil {
		t.Fatalf("stats json: %v (%s)", err, StatsJson())
	}
	return m
}

func parseLog(t *testing.T) []LogEntry {
	t.Helper()
	var entries []LogEntry
	if err := json.Unmarshal([]byte(QueryLogJson(100)), &entries); err != nil {
		t.Fatalf("query log json: %v (%s)", err, QueryLogJson(100))
	}
	return entries
}

func TestUpstreamUDPAndLogStats(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	up := startUDPServer(t, "93.184.216.34")
	if err := SetUpstreams(up, "fastest", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}

	resp := mustProcess(t, "example.com", dns.TypeA, 0x1234)
	if resp.Id != 0x1234 {
		t.Fatalf("response id = %#x, want 0x1234", resp.Id)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != "93.184.216.34" {
		t.Fatalf("A = %s, want 93.184.216.34", got)
	}

	st := parseStats(t)
	if st["total"] != 1 || st["allowed"] != 1 || st["blocked"] != 0 || st["errors"] != 0 {
		t.Fatalf("stats = %v, want total=1 allowed=1 blocked=0 errors=0", st)
	}
	if _, ok := st["avgMs"]; !ok {
		t.Fatal("stats missing avgMs")
	}

	entries := parseLog(t)
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.Domain != "example.com" || e.Type != "A" || e.Blocked || e.Result != "ok" {
		t.Fatalf("log entry = %+v", e)
	}
	if e.Time <= 0 {
		t.Fatalf("log entry time = %d, want > 0", e.Time)
	}
	if !strings.Contains(e.Detail, "127.0.0.1") {
		t.Fatalf("log entry detail = %q, want upstream address", e.Detail)
	}
}

func TestBlockingResponsesAndAllowOverride(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	up := startUDPServer(t, "93.184.216.34")
	if err := SetUpstreams(up, "fastest", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	if n := SetRules("0.0.0.0 blocked.test\n:: blocked6.test\n", "0.0.0.0 allowed.blocked.test\n"); n != 2 {
		t.Fatalf("rule count = %d, want 2", n)
	}

	// A -> 0.0.0.0
	resp := mustProcess(t, "blocked.test", dns.TypeA, 0x1111)
	if resp.Id != 0x1111 {
		t.Fatalf("id = %#x, want 0x1111", resp.Id)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("blocked A rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != "0.0.0.0" {
		t.Fatalf("blocked A = %s, want 0.0.0.0", got)
	}

	// AAAA -> ::
	resp = mustProcess(t, "blocked6.test", dns.TypeAAAA, 0x2222)
	if len(resp.Answer) != 1 {
		t.Fatalf("blocked AAAA answers = %d, want 1", len(resp.Answer))
	}
	aaaa, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.AAAA", resp.Answer[0])
	}
	if got := aaaa.AAAA.String(); got != "::" {
		t.Fatalf("blocked AAAA = %s, want ::", got)
	}

	// Other type -> NXDOMAIN
	resp = mustProcess(t, "blocked.test", dns.TypeMX, 0x3333)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("blocked MX rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("blocked MX has answers: %v", resp.Answer)
	}

	// Subdomain blocked too.
	resp = mustProcess(t, "sub.blocked.test", dns.TypeA, 0x4444)
	if got := firstA(t, resp); got != "0.0.0.0" {
		t.Fatalf("sub.blocked.test A = %s, want 0.0.0.0", got)
	}

	// Allow override reaches the real upstream.
	resp = mustProcess(t, "allowed.blocked.test", dns.TypeA, 0x5555)
	if got := firstA(t, resp); got != "93.184.216.34" {
		t.Fatalf("allowed.blocked.test A = %s, want upstream answer", got)
	}

	st := parseStats(t)
	if st["total"] != 5 || st["blocked"] != 4 || st["allowed"] != 1 {
		t.Fatalf("stats = %v, want total=5 blocked=4 allowed=1", st)
	}
	entries := parseLog(t)
	if len(entries) != 5 {
		t.Fatalf("log entries = %d, want 5", len(entries))
	}
	for _, e := range entries {
		if e.Result == "blocked" && (!e.Blocked || e.Detail != "blocklist" || e.LatencyMs != 0) {
			t.Fatalf("blocked log entry wrong: %+v", e)
		}
	}
}

func TestFastestPool(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	up1 := startUDPServer(t, "198.51.100.1")
	up2 := startUDPServer(t, "198.51.100.2")
	if err := SetUpstreams(up1+","+up2, "fastest", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "pool.test", dns.TypeA, 0x7777)
	got := firstA(t, resp)
	if got != "198.51.100.1" && got != "198.51.100.2" {
		t.Fatalf("pool answer = %s, want one of the two upstreams", got)
	}
	st := parseStats(t)
	if st["allowed"] != 1 || st["errors"] != 0 {
		t.Fatalf("stats = %v, want allowed=1 errors=0", st)
	}
}

func TestFailoverPool(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	up1 := startUDPServer(t, "198.51.100.1")
	up2 := startUDPServer(t, "198.51.100.2")

	// Failover with two working upstreams uses the first one.
	if err := SetUpstreams(up1+","+up2, "failover", 2000, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "failover.test", dns.TypeA, 0x8888)
	if got := firstA(t, resp); got != "198.51.100.1" {
		t.Fatalf("failover answer = %s, want first upstream 198.51.100.1", got)
	}

	// Failover where the first upstream is dead must use the second one.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()
	if err := SetUpstreams("udp://"+deadAddr+","+up2, "failover", 400, false, false); err != nil {
		t.Fatalf("SetUpstreams (dead first): %v", err)
	}
	resp = mustProcess(t, "failover2.test", dns.TypeA, 0x9999)
	if got := firstA(t, resp); got != "198.51.100.2" {
		t.Fatalf("failover answer = %s, want second upstream 198.51.100.2", got)
	}
}

func TestUpstreamErrorGivesServfailAndLogs(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()

	// Point bootstrap at the same dead server so the plain fallback also fails.
	if err := SetQos(true, 2000, 0, 0, deadAddr, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	if err := SetUpstreams("udp://"+deadAddr, "fastest", 250, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "down.test", dns.TypeA, 0xaaaa)
	if resp.Id != 0xaaaa {
		t.Fatalf("servfail id = %#x, want 0xaaaa", resp.Id)
	}
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	st := parseStats(t)
	if st["errors"] != 1 || st["allowed"] != 0 {
		t.Fatalf("stats = %v, want errors=1 allowed=0", st)
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "error" || entries[0].Detail == "" {
		t.Fatalf("error log entry wrong: %+v", entries)
	}
}

func TestQueryLogNewestFirstAndClear(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)
	up := startUDPServer(t, "93.184.216.34")
	if err := SetUpstreams(up, "fastest", 3000, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	for _, name := range []string{"a.test", "b.test", "c.test"} {
		_ = mustProcess(t, name, dns.TypeA, 1)
	}
	entries := parseLog(t)
	if len(entries) != 3 {
		t.Fatalf("log entries = %d, want 3", len(entries))
	}
	if entries[0].Domain != "c.test" || entries[1].Domain != "b.test" || entries[2].Domain != "a.test" {
		t.Fatalf("log not newest-first: %+v", entries)
	}
	if got := QueryLogJson(2); strings.Count(got, `"domain"`) != 2 {
		t.Fatalf("QueryLogJson(2) limit ignored: %s", got)
	}
	ClearQueryLog()
	if got := QueryLogJson(10); got != "[]" {
		t.Fatalf("log after clear = %s, want []", got)
	}
	st := parseStats(t)
	if st["total"] != 3 {
		t.Fatalf("total after clear = %v, want 3", st["total"])
	}
}

func TestProcessQueryIgnoresInvalidInput(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	if got := processQuery(context.Background(), []byte{1, 2, 3}); got != nil {
		t.Fatalf("malformed query returned %v, want nil", got)
	}

	// A DNS response (QR bit set) must be ignored.
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Response = true
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	if got := processQuery(context.Background(), wire); got != nil {
		t.Fatalf("response packet returned %v, want nil", got)
	}
	if st := parseStats(t); st["total"] != 0 {
		t.Fatalf("invalid input changed stats: %v", st)
	}
}

func TestSetUpstreamsValidation(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	if err := SetUpstreams("", "fastest", 1000, false, false); err == nil {
		t.Fatal("empty upstream list accepted")
	}
	if err := SetUpstreams(" , \n ", "fastest", 1000, false, false); err == nil {
		t.Fatal("blank upstream list accepted")
	}
	if err := SetUpstreams("bogus://dns.example", "fastest", 1000, false, false); err == nil {
		t.Fatal("bogus scheme accepted")
	}
	// Port-less schemes must be accepted; dnsproxy applies default ports.
	if err := SetUpstreams("quic://dns.example,h3://dns.example/dns-query,tls://dns.example,https://dns.example/dns-query", "fastest", 1000, false, false); err != nil {
		t.Fatalf("valid port-less upstream list rejected: %v", err)
	}
	// A failed call must keep the previous configuration intact.
	if err := SetUpstreams("bogus://x", "fastest", 1000, false, false); err == nil {
		t.Fatal("bogus scheme accepted after valid config")
	}
	if cfg := currentConfig(); len(cfg.ups) != 4 {
		t.Fatalf("previous config lost after failed SetUpstreams: %d upstreams", len(cfg.ups))
	}
}

func TestNormalizeUpstreamURL(t *testing.T) {
	cases := map[string]string{
		"quic://dns.example":                      "quic://dns.example",
		"doq://dns.example":                       "quic://dns.example",
		"doh3://dns.example/dns-query":            "h3://dns.example/dns-query",
		"dot://dns.example":                       "tls://dns.example",
		"1.1.1.1":                                 "udp://1.1.1.1",
		"9.9.9.9:53":                              "udp://9.9.9.9:53",
		"https://dns.example/dns-query":           "https://dns.example/dns-query",
		"h3://dns.example/dns-query":              "h3://dns.example/dns-query",
		"sdns://AQcAAAAAAAAADjE3Ni4xMDMuMTMwLjEz": "sdns://AQcAAAAAAAAADjE3Ni4xMDMuMTMwLjEz",
	}
	for in, want := range cases {
		if got := normalizeUpstreamURL(in); got != want {
			t.Errorf("normalizeUpstreamURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitURLs(t *testing.T) {
	got := splitURLs(" quic://a.example , h3://b.example/dns-query\nhttps://c.example/dns-query; udp://1.1.1.1 ")
	want := []string{"quic://a.example", "h3://b.example/dns-query", "https://c.example/dns-query", "udp://1.1.1.1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("splitURLs = %v, want %v", got, want)
	}
}

func TestVersionAndNotRunning(t *testing.T) {
	resetStateForTest()
	if Running() {
		t.Fatal("engine reports running before Start")
	}
	Stop() // must be safe when not running
	v := Version()
	if !strings.Contains(v, "Adthink Engine") || !strings.Contains(v, "dnsproxy") {
		t.Fatalf("Version() = %q", v)
	}
}
