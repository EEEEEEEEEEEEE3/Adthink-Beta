package engine

import (
	"testing"
	"time"
)

func TestRulesHashedMatching(t *testing.T) {
	defer resetStateForTest()
	resetStateForTest()

	n := SetRules("ads.test\n*.wild.test\nbad.test", "ok.wild.test\nads.test.allowed.test")
	if n != 3 {
		t.Fatalf("rule count = %d, want 3", n)
	}
	cases := []struct {
		domain  string
		blocked bool
	}{
		{"ads.test", true},
		{"sub.ads.test", true},
		{"ads.test.allowed.test", false},
		{"a.ads.test.allowed.test", false},
		{"wild.test", false},
		{"a.wild.test", true},
		{"ok.wild.test", false},
		{"deep.ok.wild.test", false}, // allow rules also cover subdomains
		{"deep.deeper.wild.test", true},
		{"bad.test", true},
		{"other.test", false},
	}
	for _, c := range cases {
		if got := isBlockedDomain(c.domain); got != c.blocked {
			t.Errorf("isBlockedDomain(%q) = %v, want %v", c.domain, got, c.blocked)
		}
	}
}

func TestCacheStaleFallback(t *testing.T) {
	c := newQueryCache(10)
	req, resp := testAnswer(t, "stale.example.", 60)
	c.put(req, resp)

	// Force the entry to look expired.
	c.mu.Lock()
	for k, it := range c.items {
		it.expires = time.Now().Add(-time.Minute)
		c.items[k] = it
	}
	c.mu.Unlock()

	if _, ok := c.get(req); ok {
		t.Fatal("expired entry must not be a fresh hit")
	}
	stale, ok := c.getStale(req)
	if !ok {
		t.Fatal("expected stale answer")
	}
	if stale.Answer[0].Header().Ttl != staleTTL {
		t.Fatalf("stale TTL = %d, want %d", stale.Answer[0].Header().Ttl, staleTTL)
	}

	// Older than staleWindow is not served.
	c.mu.Lock()
	for k, it := range c.items {
		it.stored = time.Now().Add(-staleWindow - time.Minute)
		c.items[k] = it
	}
	c.mu.Unlock()
	if _, ok := c.getStale(req); ok {
		t.Fatal("entry older than stale window must not be served")
	}
}

func TestSetUpstreamsRoundRobinMode(t *testing.T) {
	defer resetStateForTest()
	resetStateForTest()

	if err := SetUpstreams("9.9.9.9", "roundrobin", 500, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	if cfg := currentConfig(); cfg.mode != "roundrobin" {
		t.Fatalf("mode = %q, want roundrobin", cfg.mode)
	}
	// Unknown modes still fall back to fastest.
	if err := SetUpstreams("9.9.9.9", "weird", 500, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	if cfg := currentConfig(); cfg.mode != "fastest" {
		t.Fatalf("mode = %q, want fastest", cfg.mode)
	}
}
