// Adthink Engine: block/allow rule parsing and matching.
//
// Rules are line based and accept:
//   - plain domains:            example.com
//   - hosts-file lines:         0.0.0.0 example.com  /  ::1 example.com
//   - wildcard subdomains:      *.example.com
//   - comments:                 # or ! at line start, or trailing # comment
//
// A plain domain blocks the domain itself and all of its subdomains
// (example.com also blocks ads.example.com). A wildcard (*.example.com)
// blocks only subdomains. Allow rules override block rules.
//
// Beta: rules are stored as 64-bit hashes (FNV-1a) in hash sets instead of
// full domain strings. This cuts RAM use for large blocklists by roughly 5x
// and makes matching allocation-free and O(number of labels) instead of a
// linear scan over wildcard rules.
package engine

import (
	"net"
	"strings"
	"unicode"
)

// ignoredRuleHosts are loopback/sinkhole names that appear in hosts files and
// must not turn into block rules.
var ignoredRuleHosts = map[string]struct{}{
	"localhost":             {},
	"localhost.localdomain": {},
	"local":                 {},
	"broadcasthost":         {},
	"ip6-localhost":         {},
	"ip6-loopback":          {},
	"ip6-localnet":          {},
	"ip6-mcastprefix":       {},
	"ip6-allnodes":          {},
	"ip6-allrouters":        {},
	"ip6-allhosts":          {},
}

// normalizeDomain lowercases a queried DNS name and removes the trailing dot.
func normalizeDomain(name string) string {
	d := strings.ToLower(strings.TrimSpace(name))
	d = strings.TrimSuffix(d, ".")
	return d
}

// normalizeRuleDomain parses one rule token. It returns the normalized domain,
// whether it was a wildcard (*.domain) rule, and whether the token is usable.
func normalizeRuleDomain(raw string) (domain string, wildcard bool, ok bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.Trim(d, "\"'")
	if d == "" {
		return "", false, false
	}
	if strings.HasPrefix(d, "*.") {
		wildcard = true
		d = d[2:]
	}
	d = strings.TrimLeft(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.ContainsAny(d, "*/\\:?#[]@ \t") {
		return "", false, false
	}
	if net.ParseIP(d) != nil {
		return "", false, false
	}
	if _, skip := ignoredRuleHosts[d]; skip {
		return "", false, false
	}
	// Single-label host names are too broad (and usually hosts boilerplate).
	if !strings.Contains(d, ".") {
		return "", false, false
	}
	for _, r := range d {
		if r == '.' || r == '-' || r == '_' {
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return "", false, false
		}
	}
	return d, wildcard, true
}

// ruleHash is FNV-1a 64-bit over the normalized domain bytes.
func ruleHash(d string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(d); i++ {
		h ^= uint64(d[i])
		h *= prime64
	}
	return h
}

// parseRuleText parses a newline separated rule list into hash sets of
// exact/suffix rules and wildcard (subdomain only) rules.
func parseRuleText(text string) (exact map[uint64]struct{}, wild map[uint64]struct{}) {
	exact = make(map[uint64]struct{})
	wild = make(map[uint64]struct{})
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
			continue
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var cands []string
		if net.ParseIP(strings.Trim(fields[0], "[]")) != nil {
			// Hosts-file line: every following token is a hostname.
			if len(fields) < 2 {
				continue
			}
			cands = fields[1:]
		} else if strings.Contains(fields[0], "://") {
			// URLs are not domain rules; ignore them.
			continue
		} else {
			cands = fields[:1]
		}
		for _, c := range cands {
			d, w, ok := normalizeRuleDomain(c)
			if !ok {
				continue
			}
			if w {
				wild[ruleHash(d)] = struct{}{}
			} else {
				exact[ruleHash(d)] = struct{}{}
			}
		}
	}
	return exact, wild
}

// ruleSet is an immutable snapshot of the active block and allow rules.
// Domains are kept only as 64-bit hashes to keep memory small.
type ruleSet struct {
	block     map[uint64]struct{}
	blockWild map[uint64]struct{}
	allow     map[uint64]struct{}
	allowWild map[uint64]struct{}

	blockCount int
}

// blocked reports whether domain is blocked by this rule snapshot.
// It walks the domain labels once for allow rules and once for block rules:
//
//	exact/suffix rules match the domain itself and every parent suffix;
//	wildcard (*.example.com) rules match only proper parent suffixes.
func (r *ruleSet) blocked(domain string) bool {
	if r == nil {
		return false
	}
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}

	// Allow rules always win over block rules.
	suffix, parent := d, false
	for {
		if _, ok := r.allow[ruleHash(suffix)]; ok {
			return false
		}
		if parent {
			if _, ok := r.allowWild[ruleHash(suffix)]; ok {
				return false
			}
		}
		i := strings.IndexByte(suffix, '.')
		if i < 0 || i+1 >= len(suffix) {
			break
		}
		suffix = suffix[i+1:]
		parent = true
	}

	suffix, parent = d, false
	for {
		if _, ok := r.block[ruleHash(suffix)]; ok {
			return true
		}
		if parent {
			if _, ok := r.blockWild[ruleHash(suffix)]; ok {
				return true
			}
		}
		i := strings.IndexByte(suffix, '.')
		if i < 0 || i+1 >= len(suffix) {
			break
		}
		suffix = suffix[i+1:]
		parent = true
	}
	return false
}

// SetRules replaces all active block and allow rules atomically and returns
// the number of unique block rules loaded.
func SetRules(blockRules string, allowRules string) int {
	bExact, bWild := parseRuleText(blockRules)
	aExact, aWild := parseRuleText(allowRules)
	rs := &ruleSet{
		block:      bExact,
		blockWild:  bWild,
		allow:      aExact,
		allowWild:  aWild,
		blockCount: len(bExact) + len(bWild),
	}
	rulesMu.Lock()
	rules = rs
	rulesMu.Unlock()
	return rs.blockCount
}
