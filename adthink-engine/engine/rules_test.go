package engine

import "testing"

func TestRulesParsingAndMatching(t *testing.T) {
	resetStateForTest()
	count := SetRules(`
# comment line
! adblock style comment
0.0.0.0 ads.example.com
::1 tracker.example
plain.test
*.wild.test
0.0.0.0 localhost localhost.localdomain
0.0.0.0 0.0.0.0
http://ignored.test/path
not-a-domain
`, `
allowed.example.com
ok.wild.test
`)
	if count != 4 {
		t.Fatalf("block rule count = %d, want 4", count)
	}

	cases := []struct {
		domain string
		want   bool
	}{
		{"ads.example.com", true},
		{"sub.ads.example.com", true},
		{"ADS.EXAMPLE.COM.", true},
		{"tracker.example", true},
		{"plain.test", true},
		{"x.plain.test", true},
		{"wild.test", false},           // wildcard blocks subdomains only
		{"a.wild.test", true},          // blocked by *.wild.test
		{"ok.wild.test", false},        // allow override
		{"deep.ok.wild.test", false},   // allow override covers subdomains
		{"allowed.example.com", false}, // no block rule, allow rule
		{"example.com", false},
		{"localhost", false},
		{"not-a-domain", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isBlockedDomain(tc.domain); got != tc.want {
			t.Errorf("isBlockedDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestAllowOverridesBlock(t *testing.T) {
	resetStateForTest()
	SetRules("0.0.0.0 example.com\n", "good.example.com\nok.example.com\n")
	if isBlockedDomain("example.com") != true {
		t.Fatal("example.com should be blocked")
	}
	if isBlockedDomain("bad.example.com") != true {
		t.Fatal("bad.example.com should be blocked by parent rule")
	}
	if isBlockedDomain("good.example.com") != false {
		t.Fatal("good.example.com should be allowed")
	}
	if isBlockedDomain("sub.ok.example.com") != false {
		t.Fatal("sub.ok.example.com should be allowed by parent allow rule")
	}
}

func TestWildcardDoesNotBlockApex(t *testing.T) {
	resetStateForTest()
	SetRules("*.tracker.test\n", "")
	if isBlockedDomain("tracker.test") {
		t.Fatal("apex domain must not be blocked by *.tracker.test")
	}
	if !isBlockedDomain("a.tracker.test") {
		t.Fatal("subdomain must be blocked by *.tracker.test")
	}
}

func TestEmptyRulesBlockNothing(t *testing.T) {
	resetStateForTest()
	if SetRules("", "") != 0 {
		t.Fatal("empty rules should count 0")
	}
	if isBlockedDomain("example.com") {
		t.Fatal("no rules must not block")
	}
}

func TestRuleDeduplication(t *testing.T) {
	resetStateForTest()
	count := SetRules("example.com\nexample.com\n0.0.0.0 example.com\n*.wild.test\n*.wild.test\n", "")
	if count != 2 {
		t.Fatalf("dedup count = %d, want 2", count)
	}
}
