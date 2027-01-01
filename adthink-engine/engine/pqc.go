package engine

import (
	"os"
	"strings"
	"sync"
)

// Post-quantum cryptography (beta)
//
// AdGuard DnsLibs enables hybrid post-quantum key exchange for DoH, DoT and
// DoQ by default: X25519MLKEM768 (classical X25519 + ML-KEM-768). Go's
// crypto/tls enables the same hybrid group by default since Go 1.24, and can
// turn it off at run time with GODEBUG=tlsmlkem=0. dnsproxy leaves
// CurvePreferences nil, so the GODEBUG switch controls the upstream
// handshakes too. AdGuard for Android exposes this as "Post-quantum
// cryptography" in Low-level settings -> DNS protection.

var pqcMu sync.Mutex

// SetPostQuantum enables or disables hybrid post-quantum key exchange
// (X25519MLKEM768 and the other ML-KEM hybrids) for DNS-over-TLS,
// DNS-over-HTTPS and DNS-over-QUIC upstreams. It is safe to call at any time.
func SetPostQuantum(enabled bool) {
	pqcMu.Lock()
	defer pqcMu.Unlock()

	cur := os.Getenv("GODEBUG")
	next := setGodebugValue(cur, "tlsmlkem", boolDigit(enabled))
	if next != cur {
		_ = os.Setenv("GODEBUG", next)
	}
}

// PostQuantumEnabled reports whether hybrid post-quantum key exchange is on.
// Go enables it by default, so an unset tlsmlkem value means on.
func PostQuantumEnabled() bool {
	pqcMu.Lock()
	defer pqcMu.Unlock()
	return godebugValue(os.Getenv("GODEBUG"), "tlsmlkem") != "0"
}

func boolDigit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// godebugValue returns the value of key in a GODEBUG string, or "" if absent.
func godebugValue(env, key string) string {
	val := ""
	for _, part := range strings.Split(env, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k := part
		v := ""
		if i := strings.IndexByte(part, '='); i >= 0 {
			k = part[:i]
			v = part[i+1:]
		}
		if k == key {
			val = v
		}
	}
	return val
}

// setGodebugValue returns env with key=value set, keeping all other GODEBUG
// entries in order and dropping duplicate entries for key.
func setGodebugValue(env, key, value string) string {
	parts := strings.Split(env, ",")
	out := make([]string, 0, len(parts)+1)
	found := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k := part
		if i := strings.IndexByte(part, '='); i >= 0 {
			k = part[:i]
		}
		if k == key {
			if found {
				continue
			}
			found = true
			out = append(out, key+"="+value)
			continue
		}
		out = append(out, part)
	}
	if !found {
		out = append(out, key+"="+value)
	}
	return strings.Join(out, ",")
}
