// Adthink Engine
//
// A DNS-mode VPN engine for Android. The Adthink VpnService routes only DNS
// traffic to a local TUN address. This engine reads IPv4/UDP DNS queries from
// the TUN fd, applies block/allow rules, forwards allowed queries to one or
// more upstream resolvers using AdGuard's dnsproxy (github.com/AdguardTeam/dnsproxy
// upstream package: plain UDP/TCP, DoT, DoH, DoH3, DoQ, DNSCrypt) and writes
// the DNS replies back into the TUN.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

const (
	engineVersion     = "Adthink Engine 1.1.0-beta3 (AdGuard dnsproxy v0.87.1)"
	defaultTimeout    = 5 * time.Second
	maxLogEntries     = 1000
	oldUpstreamGrace  = 30 * time.Second
	dnsServerUDPSize  = 65535
	minReadBufferSize = 2048
)

// ---------------------------------------------------------------------------
// Session / TUN loop
// ---------------------------------------------------------------------------

type session struct {
	f     *os.File
	dnsIP [4]byte

	ctx    context.Context
	cancel context.CancelFunc

	wmu    sync.Mutex // serializes writes to the TUN fd
	closed atomic.Bool
	done   chan struct{}
}

var (
	sessMu sync.Mutex
	sess   *session
)

// Start begins the TUN read/write loop on fd (an already-detached TUN file
// descriptor). dnsAddr is the IPv4 address of the VPN DNS server; DNS queries
// sent to dnsAddr:53 are handled. Start returns immediately and does not
// block. If a session is already running, it is stopped first.
func Start(fd int, mtu int, dnsAddr string) error {
	if fd < 0 {
		return fmt.Errorf("adthink: invalid tun fd %d", fd)
	}
	ip := net.ParseIP(strings.TrimSpace(dnsAddr))
	if ip == nil {
		return fmt.Errorf("adthink: invalid dns address %q", dnsAddr)
	}
	dnsIP, ok := ipv4ToArray(ip)
	if !ok {
		return fmt.Errorf("adthink: dns address %q must be IPv4", dnsAddr)
	}
	if mtu <= 0 {
		mtu = 1500
	}
	if mtu > dnsServerUDPSize {
		mtu = dnsServerUDPSize
	}

	// Replace any previous session cleanly.
	Stop()

	f := os.NewFile(uintptr(fd), "tun")
	if f == nil {
		return fmt.Errorf("adthink: cannot wrap tun fd %d", fd)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		f:      f,
		dnsIP:  dnsIP,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	sessMu.Lock()
	sess = s
	sessMu.Unlock()
	go s.loop(mtu)
	return nil
}

// Stop stops the TUN loop, closes the TUN fd and cancels in-flight work. It is
// safe to call when the engine is not running. Start may be called again after
// Stop returns.
func Stop() {
	sessMu.Lock()
	s := sess
	sess = nil
	sessMu.Unlock()
	if s == nil {
		return
	}
	s.stop()
}

func (s *session) stop() {
	s.closed.Store(true)
	s.cancel()
	// If the fd is pollable, an expired read deadline wakes a blocked Read
	// before Close. Either way Close releases the fd.
	_ = s.f.SetReadDeadline(time.Now())
	_ = s.f.Close()
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
}

// Running reports whether a TUN session is active.
func Running() bool {
	sessMu.Lock()
	s := sess
	sessMu.Unlock()
	return s != nil && !s.closed.Load()
}

func (s *session) loop(mtu int) {
	defer func() {
		s.closed.Store(true)
		sessMu.Lock()
		if sess == s {
			sess = nil
		}
		sessMu.Unlock()
		_ = s.f.Close()
		close(s.done)
	}()

	bufSize := mtu + 4
	if bufSize < minReadBufferSize {
		bufSize = minReadBufferSize
	}
	if bufSize > dnsServerUDPSize {
		bufSize = dnsServerUDPSize
	}
	buf := make([]byte, bufSize)

	for {
		n, err := s.f.Read(buf)
		if err != nil {
			if s.closed.Load() || s.ctx.Err() != nil {
				return
			}
			if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			// Avoid a busy loop on an unexpected persistent read error.
			return
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		q, ok := parseQuery(pkt, s.dnsIP)
		if !ok {
			continue
		}
		go s.handleQuery(q, mtu)
	}
}

func (s *session) handleQuery(q queryPacket, mtu int) {
	resp := processQuery(s.ctx, q.payload)
	if resp == nil {
		return
	}
	// A DNS reply that would not fit into one TUN packet is sent back with the
	// TC (truncated) bit set and no answers, so the client knows the answer was
	// cut and can retry over TCP elsewhere. Never emit an oversized packet.
	if mtu > 0 && len(resp)+28 > mtu {
		m := new(dns.Msg)
		if err := m.Unpack(resp); err == nil {
			m.Truncated = true
			m.Answer = nil
			if packed, perr := m.Pack(); perr == nil {
				resp = packed
			}
		}
		if len(resp)+28 > mtu {
			return
		}
	}
	reply := buildReplyPacket(q, resp)
	s.wmu.Lock()
	if !s.closed.Load() {
		_, _ = s.f.Write(reply)
	}
	s.wmu.Unlock()
}

// ---------------------------------------------------------------------------
// Query processing: rules -> upstream exchange -> log/stats
// ---------------------------------------------------------------------------

// blockResponse builds the synthetic answer for a blocked domain:
// A -> 0.0.0.0, AAAA -> ::, anything else -> NXDOMAIN.
func blockResponse(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	if len(req.Question) == 0 {
		resp.SetRcode(req, dns.RcodeFormatError)
		return resp
	}
	q := req.Question[0]
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: 60}
	switch q.Qtype {
	case dns.TypeA:
		hdr.Rrtype = dns.TypeA
		resp.SetReply(req)
		resp.RecursionAvailable = true
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero.To4()}}
	case dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		resp.SetReply(req)
		resp.RecursionAvailable = true
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	default:
		resp.SetRcode(req, dns.RcodeNameError)
		resp.RecursionAvailable = true
	}
	return resp
}

func qtypeString(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok && s != "" {
		return s
	}
	return strconv.Itoa(int(t))
}

// processQuery handles one DNS wire query (from TUN or tests) and returns the
// DNS wire response, or nil if the query must be ignored.
func processQuery(parent context.Context, query []byte) []byte {
	start := time.Now()

	req := new(dns.Msg)
	if err := req.Unpack(query); err != nil {
		return nil
	}
	if req.Response {
		return nil
	}

	domain := ""
	qtype := ""
	if len(req.Question) > 0 {
		domain = normalizeDomain(req.Question[0].Name)
		qtype = qtypeString(req.Question[0].Qtype)
	}

	noteQuery()

	if domain != "" && isBlockedDomain(domain) {
		resp := blockResponse(req)
		out, err := resp.Pack()
		if err != nil {
			return nil
		}
		noteBlocked(LogEntry{
			Time:      start.UnixMilli(),
			Domain:    domain,
			Type:      qtype,
			Blocked:   true,
			LatencyMs: 0,
			Result:    "blocked",
			Detail:    "blocklist",
		})
		return out
	}

	cfg := currentConfig()
	qs := currentQos()
	latencyStart := time.Now()

	var resp *dns.Msg
	var detail string
	var err error
	if cached, ok := qs.cache.get(req); ok {
		resp = cached
		detail = "cache"
		noteCacheHit(false)
	} else {
		timeout := cfg.timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		if len(cfg.ups) > 1 {
			if cfg.mode == "failover" || cfg.mode == "roundrobin" {
				// Failover/round-robin gives every upstream its own timeout budget,
				// plus room for the TCP fallback pass.
				timeout *= time.Duration(len(cfg.ups)) * 2
			} else {
				// Fastest races all upstreams, then retries TCP-capable ones.
				timeout *= 2
			}
		}
		ctx, cancel := context.WithTimeout(parent, timeout)
		resp, detail, err = cfg.exchange(ctx, req)
		cancel()
		if err != nil || resp == nil {
			if err == nil {
				err = errors.New("empty upstream response")
			}
			// Last resort: try the configured bootstrap servers as plain UDP
			// DNS with a fresh timeout. Skipped when a proxy is on or when
			// encrypted-DNS-only mode is enabled.
			if fbResp, fbDetail, fbErr := bootstrapFallback(parent, req, cfg.timeout); fbErr == nil && fbResp != nil {
				resp, detail, err = fbResp, fbDetail, nil
			}
		}
		if err == nil && resp != nil {
			// Apply QoS TTL limits to upstream answers, then cache them.
			clampTTLs(resp, qs.settings.minTTL, qs.settings.maxTTL)
			qs.cache.put(req, resp)
		} else if qs.settings.staleOnError {
			// Beta: serve an expired cached answer when every upstream failed.
			if stale, ok := qs.cache.getStale(req); ok {
				resp = stale
				detail = "stale cache"
				err = nil
				noteCacheHit(true)
			}
		}
	}
	lat := time.Since(latencyStart)
	latencyMs := lat.Milliseconds()

	if err != nil || resp == nil {
		if err == nil {
			err = errors.New("empty upstream response")
		}
		noteError(LogEntry{
			Time:      start.UnixMilli(),
			Domain:    domain,
			Type:      qtype,
			Blocked:   false,
			LatencyMs: latencyMs,
			Result:    "error",
			Detail:    err.Error(),
		})
		fail := new(dns.Msg)
		fail.SetRcode(req, dns.RcodeServerFailure)
		out, perr := fail.Pack()
		if perr != nil {
			return nil
		}
		return out
	}

	resp.Id = req.Id
	noteAllowed(LogEntry{
		Time:      start.UnixMilli(),
		Domain:    domain,
		Type:      qtype,
		Blocked:   false,
		LatencyMs: latencyMs,
		Result:    "ok",
		Detail:    detail,
	})
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

// ---------------------------------------------------------------------------
// Upstream configuration (AdGuard dnsproxy)
// ---------------------------------------------------------------------------

// upstreamConfig is an immutable snapshot of the configured upstreams.
type upstreamConfig struct {
	urls    []string
	mode    string
	timeout time.Duration
	ups     []upstream.Upstream
	rr      atomic.Uint64 // round-robin counter (beta)
}

// urlAt returns the configured URL for upstream index i (or "").
func (c *upstreamConfig) urlAt(i int) string {
	if c != nil && i >= 0 && i < len(c.urls) {
		return c.urls[i]
	}
	return ""
}

// tryUpstream exchanges req with upstream i using its own timeout budget.
func (c *upstreamConfig) tryUpstream(ctx context.Context, i int, req *dns.Msg) (*dns.Msg, error) {
	perTry := c.timeout
	if perTry <= 0 {
		perTry = defaultTimeout
	}
	uctx, cancel := context.WithTimeout(ctx, perTry)
	defer cancel()
	resp, err := c.ups[i].Exchange(uctx, req.Copy())
	if err == nil && resp == nil {
		err = errors.New("empty upstream response")
	}
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return resp, err
}

// isTCPCapableURL reports whether an upstream URL uses a TCP based transport
// (DoH, DoT or plain DNS over TCP). QUIC based transports (quic://, h3://) and
// plain UDP use UDP, which many networks and VPNs block.
func isTCPCapableURL(raw string) bool {
	s := normalizeUpstreamURL(raw)
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "tls://") ||
		strings.HasPrefix(lower, "tcp://")
}

// tcpCapable returns the indexes of the TCP capable upstreams in pool order.
func (c *upstreamConfig) tcpCapable() []int {
	out := make([]int, 0, len(c.ups))
	for i := range c.ups {
		if isTCPCapableURL(c.urlAt(i)) {
			out = append(out, i)
		}
	}
	return out
}

// poolError wraps upstream failures in one readable message, so the query log
// does not show only a raw single transport error such as an H3 failure when
// every upstream failed.
func poolError(err error) error {
	if err == nil {
		return errors.New("adthink: all upstreams failed")
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if len(msg) > 300 {
		msg = msg[:297] + "..."
	}
	return fmt.Errorf("adthink: all upstreams failed: %s", msg)
}

func (c *upstreamConfig) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	if c == nil || len(c.ups) == 0 {
		return nil, "", errors.New("adthink: no upstream configured")
	}
	n := len(c.ups)

	if c.mode == "failover" || c.mode == "roundrobin" {
		start := 0
		if c.mode == "roundrobin" && n > 0 {
			// Beta: round-robin spreads queries over the pool, then fails over in order.
			start = int((c.rr.Add(1) - 1) % uint64(n))
		}
		var lastErr error
		for k := 0; k < n; k++ {
			i := (start + k) % n
			resp, err := c.tryUpstream(ctx, i, req)
			if err == nil && resp != nil {
				return resp, c.urlAt(i), nil
			}
			if err != nil {
				lastErr = err
			}
			if ctx.Err() != nil {
				lastErr = ctx.Err()
				break
			}
		}
		// Guaranteed fallback pass: retry TCP capable upstreams (DoH, DoT,
		// TCP DNS) with a fresh per-upstream timeout. A failed DoQ or DoH3
		// attempt must never break DNS while a TCP upstream works.
		if ctx.Err() == nil {
			for _, i := range c.tcpCapable() {
				resp, err := c.tryUpstream(ctx, i, req)
				if err == nil && resp != nil {
					return resp, c.urlAt(i), nil
				}
				if err != nil {
					lastErr = err
				}
				if ctx.Err() != nil {
					lastErr = ctx.Err()
					break
				}
			}
		}
		return nil, "", poolError(lastErr)
	}

	// "fastest" (default): query all upstreams in parallel and return the
	// first successful answer (AdGuard dnsproxy ExchangeParallel semantics).
	resp, resolved, err := upstream.ExchangeParallel(ctx, c.ups, req)
	if err == nil && resp != nil {
		detail := "pool"
		if resolved != nil {
			if addr := strings.TrimSpace(resolved.Address()); addr != "" {
				detail = addr
			}
		}
		return resp, detail, nil
	}
	if err == nil {
		err = errors.New("empty upstream response")
	}

	// Fallback pass: retry TCP capable upstreams sequentially with a fresh
	// timeout each. This keeps DNS working when DoQ/DoH3 fail (for example on
	// networks or VPNs that drop UDP 443) and reports the real fallback result
	// instead of a raw H3/QUIC transport error.
	lastErr := err
	if ctx.Err() == nil {
		for _, i := range c.tcpCapable() {
			r, e := c.tryUpstream(ctx, i, req)
			if e == nil && r != nil {
				return r, c.urlAt(i), nil
			}
			if e != nil {
				lastErr = e
			}
			if ctx.Err() != nil {
				lastErr = ctx.Err()
				break
			}
		}
	} else {
		lastErr = ctx.Err()
	}
	return nil, "", poolError(lastErr)
}

var (
	cfgMu sync.RWMutex
	conf  = &upstreamConfig{mode: "fastest", timeout: defaultTimeout}
)

func currentConfig() *upstreamConfig {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return conf
}

// splitURLs splits a comma/newline/semicolon/whitespace separated URL list.
func splitURLs(s string) []string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ',', ';', '\n', '\r', '\t', ' ':
			return true
		}
		return false
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizeUpstreamURL adds a scheme for bare host/IP entries and accepts a
// few friendly scheme aliases. Ports are optional; dnsproxy applies the
// protocol default (443 for https/h3, 853 for tls/quic, 53 for udp/tcp).
func normalizeUpstreamURL(raw string) string {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "doq://"):
		return "quic://" + s[len("doq://"):]
	case strings.HasPrefix(lower, "doh3://"):
		return "h3://" + s[len("doh3://"):]
	case strings.HasPrefix(lower, "dot://"):
		return "tls://" + s[len("dot://"):]
	}
	if strings.Contains(s, "://") {
		return s
	}
	// Bare host, IP or IP:port means plain DNS.
	return "udp://" + s
}

// SetUpstreams configures the upstream resolvers used for allowed queries.
//
// urlsCsv is a comma (or newline/space) separated list of upstream URLs in any
// scheme supported by AdGuard dnsproxy: https:// (DoH), h3:// (DoH3),
// quic:// (DoQ), tls:// (DoT), udp:// or tcp:// (plain DNS), sdns://
// (DNSCrypt). Ports are optional (defaults 443/853/53). Bare host or IP
// entries are treated as plain DNS (udp://).
//
// mode is "fastest" (race all upstreams, first successful answer wins) or
// "failover" (try in order). timeoutMs <= 0 uses 5000 ms.
//
// It may be called while the VPN is running; the new configuration replaces
// the old one atomically and in-flight queries finish on the old upstreams.
func SetUpstreams(urlsCsv string, mode string, timeoutMs int, preferIPv6 bool, insecure bool) error {
	urls := splitURLs(urlsCsv)
	if len(urls) == 0 {
		return errors.New("adthink: at least one upstream URL is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "failover" && mode != "roundrobin" {
		mode = "fastest"
	}
	timeout := defaultTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	opts := &upstream.Options{
		Timeout:            timeout,
		PreferIPv6:         preferIPv6,
		InsecureSkipVerify: insecure,
		// Resolve upstream host names with direct plain DNS to public
		// bootstrap servers, never through the VPN's own DNS (no loop).
		Bootstrap: bootstrapResolver,
	}
	ups := make([]upstream.Upstream, 0, len(urls))
	usedURLs := make([]string, 0, len(urls))
	if proxy := currentProxy(); proxy != nil {
		// Beta: route DoH, DoT and TCP DNS through the outbound proxy. UDP based
		// schemes (udp://, quic://, h3://, sdns://) cannot use a TCP proxy and
		// are skipped.
		for _, raw := range urls {
			addr := normalizeUpstreamURL(raw)
			u, ok := newProxyUpstream(addr, proxy, timeout, insecure)
			if !ok {
				continue
			}
			ups = append(ups, u)
			usedURLs = append(usedURLs, raw)
		}
		if len(ups) == 0 {
			return errors.New("adthink: proxy mode supports https:// (DoH), tls:// (DoT) and tcp:// only")
		}
	} else {
		for _, raw := range urls {
			addr := normalizeUpstreamURL(raw)
			u, err := upstream.AddressToUpstream(addr, opts)
			if err != nil {
				for _, old := range ups {
					_ = old.Close()
				}
				return fmt.Errorf("adthink: upstream %q: %w", raw, err)
			}
			ups = append(ups, u)
			usedURLs = append(usedURLs, raw)
		}
	}

	next := &upstreamConfig{urls: usedURLs, mode: mode, timeout: timeout, ups: ups}
	cfgMu.Lock()
	old := conf
	conf = next
	cfgMu.Unlock()

	if old != nil && len(old.ups) > 0 {
		// Give in-flight queries on the old config time to finish.
		time.AfterFunc(oldUpstreamGrace, func() {
			for _, u := range old.ups {
				_ = u.Close()
			}
		})
	}
	return nil
}

// ---------------------------------------------------------------------------
// Rules state
// ---------------------------------------------------------------------------

var (
	rulesMu sync.RWMutex
	rules   = &ruleSet{}
)

func isBlockedDomain(domain string) bool {
	rulesMu.RLock()
	r := rules
	rulesMu.RUnlock()
	return r.blocked(domain)
}

// ---------------------------------------------------------------------------
// Stats and query log
// ---------------------------------------------------------------------------

// LogEntry is one row of the query log returned by QueryLogJson.
type LogEntry struct {
	Time      int64  `json:"time"`
	Domain    string `json:"domain"`
	Type      string `json:"type"`
	Blocked   bool   `json:"blocked"`
	LatencyMs int64  `json:"latencyMs"`
	Result    string `json:"result"`
	Detail    string `json:"detail"`
}

type statsOut struct {
	Total     int64   `json:"total"`
	Blocked   int64   `json:"blocked"`
	Allowed   int64   `json:"allowed"`
	Errors    int64   `json:"errors"`
	AvgMs     float64 `json:"avgMs"`
	CacheHits int64   `json:"cacheHits"`
	StaleHits int64   `json:"staleHits"`
}

var (
	statsMu        sync.Mutex
	stTotal        int64
	stBlocked      int64
	stAllowed      int64
	stErrors       int64
	stLatencyCount int64
	stLatencySum   float64
	stCacheHits    int64
	stStaleHits    int64
)

func noteCacheHit(stale bool) {
	statsMu.Lock()
	if stale {
		stStaleHits++
	}
	stCacheHits++
	statsMu.Unlock()
}

var (
	logMu      sync.Mutex
	logEntries []LogEntry
)

func noteQuery() {
	statsMu.Lock()
	stTotal++
	statsMu.Unlock()
}

func appendLog(e LogEntry) {
	logMu.Lock()
	if len(logEntries) >= maxLogEntries {
		// Drop the oldest half to amortize the copy.
		keep := maxLogEntries / 2
		copy(logEntries, logEntries[len(logEntries)-keep:])
		logEntries = logEntries[:keep]
	}
	logEntries = append(logEntries, e)
	logMu.Unlock()
}

func noteBlocked(e LogEntry) {
	statsMu.Lock()
	stBlocked++
	statsMu.Unlock()
	appendLog(e)
}

func noteAllowed(e LogEntry) {
	statsMu.Lock()
	stAllowed++
	stLatencyCount++
	stLatencySum += float64(e.LatencyMs)
	statsMu.Unlock()
	appendLog(e)
}

func noteError(e LogEntry) {
	// Failed queries count as errors, not in the average answer latency.
	statsMu.Lock()
	stErrors++
	statsMu.Unlock()
	appendLog(e)
}

// StatsJson returns a JSON object with the counters:
// {"total":int,"blocked":int,"allowed":int,"errors":int,"avgMs":number}
func StatsJson() string {
	statsMu.Lock()
	out := statsOut{
		Total:     stTotal,
		Blocked:   stBlocked,
		Allowed:   stAllowed,
		Errors:    stErrors,
		CacheHits: stCacheHits,
		StaleHits: stStaleHits,
	}
	if stLatencyCount > 0 {
		out.AvgMs = math.Round((stLatencySum/float64(stLatencyCount))*100) / 100
	}
	statsMu.Unlock()
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// QueryLogJson returns the last `limit` query log entries as a JSON array,
// newest first. Each entry has keys: time, domain, type, blocked, latencyMs,
// result ("blocked"|"ok"|"error"), detail.
func QueryLogJson(limit int) string {
	if limit <= 0 {
		limit = 100
	}
	logMu.Lock()
	n := len(logEntries)
	if limit > n {
		limit = n
	}
	out := make([]LogEntry, 0, limit)
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, logEntries[i])
	}
	logMu.Unlock()
	b, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// ClearQueryLog clears the query log. Counters are not reset.
func ClearQueryLog() {
	logMu.Lock()
	logEntries = nil
	logMu.Unlock()
}

// Version returns the engine version string.
func Version() string {
	return engineVersion
}

// resetStateForTest resets all package state between tests.
func resetStateForTest() {
	Stop()
	cfgMu.Lock()
	if conf != nil {
		for _, u := range conf.ups {
			_ = u.Close()
		}
	}
	conf = &upstreamConfig{mode: "fastest", timeout: defaultTimeout}
	cfgMu.Unlock()

	rulesMu.Lock()
	rules = &ruleSet{}
	rulesMu.Unlock()

	statsMu.Lock()
	stTotal, stBlocked, stAllowed, stErrors, stLatencyCount = 0, 0, 0, 0, 0
	stLatencySum = 0
	stCacheHits, stStaleHits = 0, 0
	statsMu.Unlock()

	logMu.Lock()
	logEntries = nil
	logMu.Unlock()

	qosMu.Lock()
	qosCurrent = newQosState(defaultQosSettings())
	qosMu.Unlock()
	setBootstrapServers(defaultBootstrapServers)
	clearProxyForTest()
	SetEncryptedOnly(false)
}
