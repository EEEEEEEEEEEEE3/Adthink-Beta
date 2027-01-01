package engine

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// withBootstrapServers replaces the package bootstrap servers for the
// duration of a test using startUDPServer-style local plain DNS servers.
func withBootstrapServers(t *testing.T, servers ...string) {
	t.Helper()
	old := bootstrapServers
	bootstrapServers = servers
	bootstrapResolver = newDirectBootstrapResolver()
	t.Cleanup(func() {
		bootstrapServers = old
		bootstrapResolver = newDirectBootstrapResolver()
	})
}

func TestBootstrapResolverDirectLookup(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	// The local test server answers A with 93.184.216.34 and AAAA with
	// 2001:db8::1 for any name.
	up := startUDPServer(t, "93.184.216.34")
	server := up[len("udp://"):]
	withBootstrapServers(t, server)

	r := newDirectBootstrapResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addrs, err := r.LookupNetIP(ctx, "ip", "dns.example.")
	if err != nil {
		t.Fatalf("LookupNetIP(ip): %v", err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("2001:db8::1"),
	}
	if len(addrs) != 2 || addrs[0] != want[0] || addrs[1] != want[1] {
		t.Fatalf("LookupNetIP(ip) = %v, want %v", addrs, want)
	}

	v4, err := r.LookupNetIP(ctx, "ip4", "dns.example")
	if err != nil {
		t.Fatalf("LookupNetIP(ip4): %v", err)
	}
	if len(v4) != 1 || v4[0] != want[0] {
		t.Fatalf("LookupNetIP(ip4) = %v, want [%v]", v4, want[0])
	}

	v6, err := r.LookupNetIP(ctx, "ip6", "dns.example")
	if err != nil {
		t.Fatalf("LookupNetIP(ip6): %v", err)
	}
	if len(v6) != 1 || v6[0] != want[1] {
		t.Fatalf("LookupNetIP(ip6) = %v, want [%v]", v6, want[1])
	}

	// IP literals are returned without any DNS lookup.
	lit, err := r.LookupNetIP(ctx, "ip", "10.1.2.3")
	if err != nil || len(lit) != 1 || lit[0] != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("LookupNetIP(literal) = %v, %v", lit, err)
	}
}

func TestBootstrapResolverCaching(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ready := make(chan struct{})
	var queries atomic.Int64
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			queries.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("198.51.100.7").To4(),
				}}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("bootstrap test server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	withBootstrapServers(t, pc.LocalAddr().String())

	r := newDirectBootstrapResolver()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		addrs, err := r.LookupNetIP(ctx, "ip4", "cached.example")
		if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("198.51.100.7") {
			t.Fatalf("lookup %d = %v, %v", i, addrs, err)
		}
	}
	// One A query for the first lookup; the next two come from the cache.
	if q := queries.Load(); q > 2 {
		t.Fatalf("bootstrap cache not used: %d queries for 3 lookups", q)
	}
}

func TestBootstrapResolverFailsOverDeadServer(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	up := startUDPServer(t, "203.0.113.5")
	good := up[len("udp://"):]

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := pc.LocalAddr().String()
	_ = pc.Close()
	withBootstrapServers(t, dead, good)

	r := newDirectBootstrapResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, "ip4", "failover.example")
	if err != nil {
		t.Fatalf("LookupNetIP with dead first server: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("addrs = %v, want 203.0.113.5", addrs)
	}
}

func TestBootstrapResolverNXDomain(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetRcode(r, dns.RcodeNameError)
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("NXDOMAIN test server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	withBootstrapServers(t, pc.LocalAddr().String())

	r := newDirectBootstrapResolver()
	if addrs, err := r.LookupNetIP(context.Background(), "ip", "missing.example"); err == nil {
		t.Fatalf("NXDOMAIN returned addrs=%v, err=nil; want an error", addrs)
	}
}
