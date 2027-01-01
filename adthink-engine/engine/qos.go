// Adthink Engine: QoS controls (DNS answer cache, TTL limits, custom bootstrap).
package engine

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultCacheEntries = 2000
	staleWindow         = 24 * time.Hour
	staleTTL            = 30
)

var defaultBootstrapServers = []string{
	"1.1.1.1:53",
	"8.8.8.8:53",
	"9.9.9.9:53",
}

type qosSettings struct {
	cacheEnabled bool
	cacheEntries int
	minTTL       uint32
	maxTTL       uint32
	bootstrap    []string
	staleOnError bool
}

type qosState struct {
	settings qosSettings
	cache    *queryCache
}

var (
	qosMu      sync.RWMutex
	qosCurrent = newQosState(defaultQosSettings())
)

func defaultQosSettings() qosSettings {
	return qosSettings{
		cacheEnabled: true,
		cacheEntries: defaultCacheEntries,
		bootstrap:    append([]string(nil), defaultBootstrapServers...),
	}
}

func newQosState(s qosSettings) *qosState {
	st := &qosState{settings: s}
	if s.cacheEnabled && s.cacheEntries > 0 {
		st.cache = newQueryCache(s.cacheEntries)
	} else {
		st.cache = newQueryCache(0)
	}
	return st
}

func currentQos() *qosState {
	qosMu.RLock()
	defer qosMu.RUnlock()
	return qosCurrent
}

// SetQos updates the QoS settings of the engine.
//
// cacheEnabled turns the in-memory DNS answer cache on or off. cacheEntries is
// the maximum number of cached answers (default 2000; <= 0 keeps the default).
// minTtlSec and maxTtlSec clamp answer TTLs (0 means no limit). A max below a
// non-zero min is rejected.
//
// bootstrapCsv is a comma separated list of plain-DNS bootstrap resolvers
// (IP or IP:port) used to resolve upstream host names. An empty value uses the
// built-in servers (1.1.1.1, 8.8.8.8, 9.9.9.9 on port 53).
//
// SetQos clears the cache. Call SetUpstreams afterwards to apply a new
// bootstrap list to new upstreams.
//
// Beta: staleOnError keeps expired answers for up to 24 hours and serves them
// (with a short TTL) when every upstream fails.
func SetQos(cacheEnabled bool, cacheEntries int, minTtlSec int, maxTtlSec int, bootstrapCsv string, staleOnError bool) error {
	s := defaultQosSettings()
	s.cacheEnabled = cacheEnabled
	s.staleOnError = staleOnError
	if cacheEntries > 0 {
		if cacheEntries > 50000 {
			cacheEntries = 50000
		}
		s.cacheEntries = cacheEntries
	}
	if minTtlSec < 0 {
		minTtlSec = 0
	}
	if maxTtlSec < 0 {
		maxTtlSec = 0
	}
	if minTtlSec > 86400*7 {
		minTtlSec = 86400 * 7
	}
	if maxTtlSec > 86400*7 {
		maxTtlSec = 86400 * 7
	}
	if maxTtlSec > 0 && minTtlSec > maxTtlSec {
		return fmt.Errorf("adthink: min TTL %ds is larger than max TTL %ds", minTtlSec, maxTtlSec)
	}
	s.minTTL = uint32(minTtlSec)
	s.maxTTL = uint32(maxTtlSec)

	servers, err := parseBootstrapServers(bootstrapCsv)
	if err != nil {
		return err
	}
	if len(servers) > 0 {
		s.bootstrap = servers
	}

	qosMu.Lock()
	qosCurrent = newQosState(s)
	qosMu.Unlock()
	setBootstrapServers(s.bootstrap)
	return nil
}

func parseBootstrapServers(csv string) ([]string, error) {
	fields := splitURLs(csv)
	if len(fields) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		host := f
		port := "53"
		if h, p, err := net.SplitHostPort(f); err == nil {
			host, port = h, p
		} else if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			host = strings.Trim(f, "[]")
		}
		host = strings.Trim(host, "[]")
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("adthink: invalid bootstrap server %q (use an IP address)", f)
		}
		if _, err := net.LookupPort("udp", port); err != nil {
			return nil, fmt.Errorf("adthink: invalid bootstrap port in %q", f)
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// DNS answer cache
// ---------------------------------------------------------------------------

type cacheKey struct {
	name   string
	qtype  uint16
	qclass uint16
}

type cacheItem struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

type queryCache struct {
	mu    sync.Mutex
	max   int
	items map[cacheKey]cacheItem
}

func newQueryCache(max int) *queryCache {
	if max < 0 {
		max = 0
	}
	return &queryCache{max: max, items: make(map[cacheKey]cacheItem)}
}

func cacheKeyFor(req *dns.Msg) (cacheKey, bool) {
	if req == nil || len(req.Question) != 1 {
		return cacheKey{}, false
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	if name == "" {
		return cacheKey{}, false
	}
	return cacheKey{name: name, qtype: q.Qtype, qclass: q.Qclass}, true
}

// get returns a copy of a cached answer with TTLs reduced by the time the
// answer has been in the cache. The reply ID is set to the request ID.
func (c *queryCache) get(req *dns.Msg) (*dns.Msg, bool) {
	if c == nil || c.max <= 0 {
		return nil, false
	}
	k, ok := cacheKeyFor(req)
	if !ok {
		return nil, false
	}
	now := time.Now()
	c.mu.Lock()
	it, found := c.items[k]
	if found && !now.Before(it.expires) {
		// Keep the expired entry: it can still be served as a stale answer.
		found = false
	}
	c.mu.Unlock()
	if !found || it.msg == nil {
		return nil, false
	}
	resp := it.msg.Copy()
	elapsed := uint32(now.Sub(it.stored) / time.Second)
	adjustTTLs(resp, func(ttl uint32) uint32 {
		if ttl > elapsed {
			return ttl - elapsed
		}
		return 0
	})
	resp.Id = req.Id
	return resp, true
}

// getStale returns an expired cached answer if it is no older than
// staleWindow. The answer gets a short TTL so clients retry soon.
func (c *queryCache) getStale(req *dns.Msg) (*dns.Msg, bool) {
	if c == nil || c.max <= 0 {
		return nil, false
	}
	k, ok := cacheKeyFor(req)
	if !ok {
		return nil, false
	}
	now := time.Now()
	c.mu.Lock()
	it, found := c.items[k]
	c.mu.Unlock()
	if !found || it.msg == nil {
		return nil, false
	}
	if now.Before(it.expires) {
		// Not stale: a normal get() covers this.
		return nil, false
	}
	if now.After(it.stored.Add(staleWindow)) {
		return nil, false
	}
	resp := it.msg.Copy()
	adjustTTLs(resp, func(uint32) uint32 { return staleTTL })
	resp.Id = req.Id
	return resp, true
}

// put stores a successful answer. Negative, truncated and empty answers are
// not cached. The cache lifetime is the smallest answer TTL.
func (c *queryCache) put(req, resp *dns.Msg) {
	if c == nil || c.max <= 0 || req == nil || resp == nil {
		return
	}
	if resp.Rcode != dns.RcodeSuccess || resp.Truncated || len(resp.Answer) == 0 {
		return
	}
	k, ok := cacheKeyFor(req)
	if !ok {
		return
	}
	ttl, ok := minAnswerTTL(resp)
	if !ok || ttl == 0 {
		return
	}
	cp := resp.Copy()
	cp.Id = req.Id
	now := time.Now()
	item := cacheItem{
		msg:     cp,
		stored:  now,
		expires: now.Add(time.Duration(ttl) * time.Second),
	}
	c.mu.Lock()
	if _, exists := c.items[k]; !exists && len(c.items) >= c.max {
		c.evictLocked(now)
	}
	c.items[k] = item
	c.mu.Unlock()
}

func (c *queryCache) evictLocked(now time.Time) {
	// Drop entries that are too old to serve even as stale answers.
	for k, it := range c.items {
		if now.After(it.stored.Add(staleWindow)) {
			delete(c.items, k)
		}
	}
	// Then drop expired entries (they can no longer be fresh hits).
	for k, it := range c.items {
		if !now.Before(it.expires) {
			delete(c.items, k)
		}
	}
	if len(c.items) < c.max {
		return
	}
	// Still full: drop the entry that expires first (and for ties, the oldest).
	var victim cacheKey
	var best time.Time
	first := true
	for k, it := range c.items {
		if first || it.expires.Before(best) {
			victim = k
			best = it.expires
			first = false
		}
	}
	if !first {
		delete(c.items, victim)
	}
}

func minAnswerTTL(msg *dns.Msg) (uint32, bool) {
	min := uint32(0)
	found := false
	for _, rr := range msg.Answer {
		if rr == nil || rr.Header() == nil || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		ttl := rr.Header().Ttl
		if !found || ttl < min {
			min = ttl
			found = true
		}
	}
	return min, found
}

// clampTTLs clamps TTL values in all sections of a DNS message when a limit is
// set. OPT pseudo-records are skipped (their TTL field is not a TTL).
func clampTTLs(msg *dns.Msg, minTTL, maxTTL uint32) {
	if msg == nil || (minTTL == 0 && maxTTL == 0) {
		return
	}
	adjustTTLs(msg, func(ttl uint32) uint32 {
		if minTTL > 0 && ttl < minTTL {
			ttl = minTTL
		}
		if maxTTL > 0 && ttl > maxTTL {
			ttl = maxTTL
		}
		return ttl
	})
}

func adjustTTLs(msg *dns.Msg, fn func(uint32) uint32) {
	for _, sec := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range sec {
			if rr == nil || rr.Header() == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			rr.Header().Ttl = fn(rr.Header().Ttl)
		}
	}
}
