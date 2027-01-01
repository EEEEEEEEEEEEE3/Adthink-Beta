// Adthink Engine: direct bootstrap resolver for upstream host names.
//
// Upstream URLs such as quic://dns.adguard-dns.com or
// https://dns.google/dns-query need the resolver host name turned into IP
// addresses. Android's system resolver would send those DNS lookups to the
// VPN's own DNS server (our TUN), which would loop back into this engine.
// To avoid that, upstream host names are resolved here with plain DNS sent
// directly to public bootstrap DNS servers by IP. The Adthink VPN only routes
// the local DNS server address (10.111.222.2/32) into the TUN, so these direct
// queries bypass the tunnel.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// bootstrapServers are plain-DNS resolvers contacted directly by IP. They are
// protected by bootstrapMu so QoS settings can change them at runtime.
var (
	bootstrapMu      sync.RWMutex
	bootstrapServers = []string{
		"1.1.1.1:53",
		"8.8.8.8:53",
		"9.9.9.9:53",
	}
)

func getBootstrapServers() []string {
	bootstrapMu.RLock()
	defer bootstrapMu.RUnlock()
	return append([]string(nil), bootstrapServers...)
}

// setBootstrapServers replaces the bootstrap server list and resets the host
// name cache. Call SetUpstreams afterwards to give new upstreams the new list.
func setBootstrapServers(list []string) {
	if len(list) == 0 {
		list = append([]string(nil), defaultBootstrapServers...)
	}
	bootstrapMu.Lock()
	bootstrapServers = append([]string(nil), list...)
	bootstrapMu.Unlock()
	bootstrapResolver = newDirectBootstrapResolver()
}

const (
	bootstrapTimeout = 4 * time.Second
	bootstrapMinTTL  = 30 * time.Second
	bootstrapMaxTTL  = 10 * time.Minute
)

type bootCacheEntry struct {
	addrs []netip.Addr
	exp   time.Time
}

// directBootstrapResolver implements [upstream.Resolver] (bootstrap.Resolver):
// LookupNetIP(ctx, network, host) where network is "ip", "ip4" or "ip6".
type directBootstrapResolver struct {
	mu    sync.Mutex
	cache map[string]bootCacheEntry
}

func newDirectBootstrapResolver() *directBootstrapResolver {
	return &directBootstrapResolver{cache: make(map[string]bootCacheEntry)}
}

// bootstrapResolver is shared by all upstream configurations.
var bootstrapResolver = newDirectBootstrapResolver()

func filterFamily(addrs []netip.Addr, network string) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		switch network {
		case "ip4":
			if !a.Is4() {
				continue
			}
		case "ip6":
			if !a.Is6() {
				continue
			}
		}
		out = append(out, a)
	}
	return out
}

func uniqueAddrs(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

// LookupNetIP resolves host using direct plain-DNS queries to the bootstrap
// servers. Results are cached briefly (bounded by the record TTL).
func (r *directBootstrapResolver) LookupNetIP(ctx context.Context, network string, host string) ([]netip.Addr, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil, errors.New("adthink: empty bootstrap host")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return filterFamily([]netip.Addr{ip}, network), nil
	}

	r.mu.Lock()
	var cached []netip.Addr
	if e, ok := r.cache[h]; ok && time.Now().Before(e.exp) {
		cached = e.addrs
	}
	r.mu.Unlock()
	if len(cached) > 0 {
		if addrs := filterFamily(cached, network); len(addrs) > 0 {
			return addrs, nil
		}
	}

	qtypes := []uint16{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "ip4":
		qtypes = []uint16{dns.TypeA}
	case "ip6":
		qtypes = []uint16{dns.TypeAAAA}
	}

	var all []netip.Addr
	var lastErr error
	minTTL := uint32(300)
	gotTTL := false
	for _, qt := range qtypes {
		ips, ttl, err := lookupDirect(ctx, h, qt)
		if err != nil {
			lastErr = err
			continue
		}
		if len(ips) > 0 {
			all = append(all, ips...)
			if !gotTTL || ttl < minTTL {
				minTTL = ttl
				gotTTL = true
			}
		}
	}
	all = uniqueAddrs(all)
	if len(all) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("adthink: bootstrap found no addresses for %s", host)
		}
		return nil, lastErr
	}

	ttl := time.Duration(minTTL) * time.Second
	if ttl < bootstrapMinTTL {
		ttl = bootstrapMinTTL
	}
	if ttl > bootstrapMaxTTL {
		ttl = bootstrapMaxTTL
	}
	r.mu.Lock()
	r.cache[h] = bootCacheEntry{addrs: all, exp: time.Now().Add(ttl)}
	r.mu.Unlock()

	addrs := filterFamily(all, network)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("adthink: bootstrap found no addresses for %s (network %s)", host, network)
	}
	return addrs, nil
}

// lookupDirect sends one plain-DNS query directly to the bootstrap servers,
// trying each server in order until one answers.
func lookupDirect(ctx context.Context, host string, qtype uint16) ([]netip.Addr, uint32, error) {
	var lastErr error
	servers := getBootstrapServers()
	for _, srv := range servers {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), qtype)
		q.RecursionDesired = true
		q.SetEdns0(1232, false)

		client := &dns.Client{Net: "udp", Timeout: bootstrapTimeout}
		qctx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
		resp, _, err := client.ExchangeContext(qctx, q, srv)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("adthink: empty bootstrap response from %s", srv)
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			if resp.Rcode == dns.RcodeNameError {
				// NXDOMAIN: valid "no such name" answer, no addresses.
				return nil, 60, nil
			}
			lastErr = fmt.Errorf("adthink: bootstrap %s answered %s", srv, dns.RcodeToString[resp.Rcode])
			continue
		}

		var ips []netip.Addr
		var ttl uint32
		gotTTL := false
		for _, rr := range resp.Answer {
			switch a := rr.(type) {
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
					ips = append(ips, ip)
					if !gotTTL || a.Hdr.Ttl < ttl {
						ttl = a.Hdr.Ttl
						gotTTL = true
					}
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(a.AAAA.To16()); ok {
					ips = append(ips, ip)
					if !gotTTL || a.Hdr.Ttl < ttl {
						ttl = a.Hdr.Ttl
						gotTTL = true
					}
				}
			}
		}
		ips = uniqueAddrs(ips)
		if len(ips) == 0 {
			lastErr = fmt.Errorf("adthink: bootstrap %s returned no %s records for %s", srv, qtypeString(qtype), host)
			continue
		}
		return ips, ttl, nil
	}
	if lastErr == nil {
		lastErr = errors.New("adthink: no bootstrap DNS servers configured")
	}
	return nil, 0, lastErr
}
