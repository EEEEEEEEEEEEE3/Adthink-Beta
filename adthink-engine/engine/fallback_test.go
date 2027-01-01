package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// When every configured upstream fails, the engine must still resolve through
// the configured bootstrap servers as plain UDP DNS, with detail "fallback ...".
func TestBootstrapFallbackWhenAllUpstreamsFail(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.55"
	up := startUDPServer(t, wantIP)
	boot := strings.TrimPrefix(up, "udp://")
	if err := SetQos(true, 2000, 0, 0, boot, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("h3://127.0.0.1:%d/dns-query,quic://127.0.0.1:%d", dead, dead)
	if err := SetUpstreams(pool, "fastest", 250, false, true); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	resp := mustProcess(t, "fallback.test", dns.TypeA, 0x7201)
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
	if len(entries) != 1 || entries[0].Result != "ok" || entries[0].Detail != "fallback "+boot {
		t.Fatalf("log entry = %+v, want detail %q", entries, "fallback "+boot)
	}
}

// Encrypted-DNS-only mode must skip the plain DNS bootstrap fallback.
func TestBootstrapFallbackSkippedEncryptedOnly(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.56"
	up := startUDPServer(t, wantIP)
	boot := strings.TrimPrefix(up, "udp://")
	if err := SetQos(true, 2000, 0, 0, boot, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("h3://127.0.0.1:%d/dns-query", dead)
	if err := SetUpstreams(pool, "fastest", 250, false, true); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	SetEncryptedOnly(true)
	resp := mustProcess(t, "no-fallback.test", dns.TypeA, 0x7202)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	st := parseStats(t)
	if st["errors"] != 1 || st["allowed"] != 0 {
		t.Fatalf("stats = %v, want errors=1 allowed=0", st)
	}
	entries := parseLog(t)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Detail, "adthink: all upstreams failed") {
		t.Fatalf("log entry = %+v, want aggregated error", entries)
	}
}

// A proxy must skip the plain DNS bootstrap fallback, because the bootstrap
// servers would not go through the proxy.
func TestBootstrapFallbackSkippedWithProxy(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	const wantIP = "198.51.100.57"
	up := startUDPServer(t, wantIP)
	boot := strings.TrimPrefix(up, "udp://")
	if err := SetQos(true, 2000, 0, 0, boot, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	dead := deadUDPPort(t)
	pool := fmt.Sprintf("udp://127.0.0.1:%d", dead)
	if err := SetUpstreams(pool, "fastest", 250, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	if err := SetProxy("http://127.0.0.1:8118"); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	resp := mustProcess(t, "no-fallback-proxy.test", dns.TypeA, 0x7203)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	st := parseStats(t)
	if st["errors"] != 1 || st["allowed"] != 0 {
		t.Fatalf("stats = %v, want errors=1 allowed=0", st)
	}
}
