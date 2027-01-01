package engine

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testAnswer(t *testing.T, name string, ttl uint32) (*dns.Msg, *dns.Msg) {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.ParseIP("93.184.216.34").To4(),
		},
	}
	return req, resp
}

func TestQueryCacheHitAndTTL(t *testing.T) {
	c := newQueryCache(10)
	req, resp := testAnswer(t, "Example.COM.", 120)
	c.put(req, resp)

	req2 := new(dns.Msg)
	req2.SetQuestion("example.com.", dns.TypeA)
	req2.Id = 4242
	got, ok := c.get(req2)
	if !ok {
		t.Fatal("expected cache hit")
	}
	if got.Id != 4242 {
		t.Fatalf("reply id = %d, want 4242", got.Id)
	}
	if len(got.Answer) != 1 || got.Answer[0].Header().Ttl > 120 {
		t.Fatalf("unexpected answer: %v", got.Answer)
	}
	// Cache must not hand out the stored message itself.
	got.Answer[0].Header().Ttl = 1
	again, ok := c.get(req2)
	if !ok || again.Answer[0].Header().Ttl != 120 {
		t.Fatalf("cache entry was mutated: %v", again)
	}
}

func TestQueryCacheSkipsNegativeAndZeroTTL(t *testing.T) {
	c := newQueryCache(10)
	req, resp := testAnswer(t, "zero.example.", 0)
	c.put(req, resp)
	if _, ok := c.get(req); ok {
		t.Fatal("zero TTL answer must not be cached")
	}
	nx := new(dns.Msg)
	nx.SetRcode(req, dns.RcodeNameError)
	c.put(req, nx)
	if _, ok := c.get(req); ok {
		t.Fatal("NXDOMAIN must not be cached")
	}
}

func TestQueryCacheEviction(t *testing.T) {
	c := newQueryCache(2)
	for _, name := range []string{"a.example.", "b.example.", "c.example."} {
		req, resp := testAnswer(t, name, 300)
		c.put(req, resp)
	}
	c.mu.Lock()
	n := len(c.items)
	c.mu.Unlock()
	if n > 2 {
		t.Fatalf("cache holds %d entries, want <= 2", n)
	}
}

func TestClampTTLs(t *testing.T) {
	_, resp := testAnswer(t, "clamp.example.", 5)
	resp.Ns = []dns.RR{&dns.NS{
		Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 100000},
		Ns:  "ns.example.",
	}}
	clampTTLs(resp, 30, 3600)
	if got := resp.Answer[0].Header().Ttl; got != 30 {
		t.Fatalf("min clamp: got %d, want 30", got)
	}
	if got := resp.Ns[0].Header().Ttl; got != 3600 {
		t.Fatalf("max clamp: got %d, want 3600", got)
	}
}

func TestSetQosValidationAndCacheToggle(t *testing.T) {
	defer resetStateForTest()
	resetStateForTest()

	if err := SetQos(true, 50, 60, 30, "", false); err == nil {
		t.Fatal("expected error when min TTL > max TTL")
	}
	if err := SetQos(true, 50, 0, 0, "not-an-ip", false); err == nil {
		t.Fatal("expected error for invalid bootstrap server")
	}
	if err := SetQos(true, 50, 10, 300, "9.9.9.9, 1.0.0.1:5353", true); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	q := currentQos()
	if q.settings.minTTL != 10 || q.settings.maxTTL != 300 || q.settings.cacheEntries != 50 {
		t.Fatalf("unexpected settings: %+v", q.settings)
	}
	if len(q.settings.bootstrap) != 2 || q.settings.bootstrap[1] != "1.0.0.1:5353" {
		t.Fatalf("unexpected bootstrap: %v", q.settings.bootstrap)
	}
	got := getBootstrapServers()
	if len(got) != 2 || got[0] != "9.9.9.9:53" {
		t.Fatalf("bootstrap servers not applied: %v", got)
	}

	if err := SetQos(false, 50, 0, 0, "", false); err != nil {
		t.Fatalf("SetQos cache off: %v", err)
	}
	req, resp := testAnswer(t, "nocache.example.", 300)
	qs := currentQos()
	qs.cache.put(req, resp)
	if _, ok := qs.cache.get(req); ok {
		t.Fatal("cache must be empty when disabled")
	}
	if got := getBootstrapServers(); len(got) != 3 {
		t.Fatalf("empty list must restore defaults, got %v", got)
	}
	_ = time.Now
}
