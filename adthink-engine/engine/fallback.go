// Adthink Engine: last-resort plain DNS fallback over the configured bootstrap
// servers, used only when every configured upstream fails.
package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

const (
	fallbackMaxTimeout = 2500 * time.Millisecond
)

var (
	fallbackMu           sync.RWMutex
	encryptedOnlyCurrent bool
)

// SetEncryptedOnly turns encrypted-DNS-only mode on or off. When it is on, the
// engine does not use the plain DNS bootstrap fallback, so it never leaks a
// plain DNS query while the user asked for encrypted DNS only.
func SetEncryptedOnly(enabled bool) {
	fallbackMu.Lock()
	encryptedOnlyCurrent = enabled
	fallbackMu.Unlock()
}

func encryptedOnlyEnabled() bool {
	fallbackMu.RLock()
	defer fallbackMu.RUnlock()
	return encryptedOnlyCurrent
}

// bootstrapFallbackAllowed reports whether the plain DNS fallback may run.
// It is skipped while a proxy is active (the bootstrap servers would bypass
// the proxy) and while encrypted-DNS-only mode is on.
func bootstrapFallbackAllowed() bool {
	if currentProxy() != nil {
		return false
	}
	return !encryptedOnlyEnabled()
}

// bootstrapFallback tries the configured bootstrap servers as plain UDP DNS
// with a fresh per-server timeout. It returns the first successful answer and
// the detail string "fallback <server>". It does not modify the configuration.
func bootstrapFallback(parent context.Context, req *dns.Msg, perTry time.Duration) (*dns.Msg, string, error) {
	if req == nil {
		return nil, "", errors.New("adthink: empty fallback request")
	}
	if !bootstrapFallbackAllowed() {
		return nil, "", errors.New("adthink: plain fallback disabled")
	}
	servers := getBootstrapServers()
	if len(servers) == 0 {
		servers = defaultBootstrapServers
	}
	if perTry <= 0 {
		perTry = fallbackMaxTimeout
	}
	if perTry > fallbackMaxTimeout {
		perTry = fallbackMaxTimeout
	}

	var lastErr error
	for _, srv := range servers {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if parent.Err() != nil {
			lastErr = parent.Err()
			break
		}
		addr := srv
		if !strings.Contains(addr, ":") {
			addr += ":53"
		}
		u, err := upstream.AddressToUpstream("udp://"+addr, &upstream.Options{
			Timeout:   perTry,
			Bootstrap: bootstrapResolver,
		})
		if err != nil {
			lastErr = err
			continue
		}
		uctx, cancel := context.WithTimeout(parent, perTry)
		resp, err := u.Exchange(uctx, req.Copy())
		cancel()
		_ = u.Close()
		if err == nil && resp != nil {
			return resp, "fallback " + srv, nil
		}
		if err == nil {
			err = errors.New("adthink: empty fallback response")
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("adthink: no fallback server configured")
	}
	return nil, "", lastErr
}
