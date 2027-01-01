package engine

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGodebugValueHelpers(t *testing.T) {
	cases := []struct {
		env, key, value, want string
	}{
		{"", "tlsmlkem", "0", "tlsmlkem=0"},
		{"http2client=0", "tlsmlkem", "0", "http2client=0,tlsmlkem=0"},
		{"tlsmlkem=0,http2client=0", "tlsmlkem", "1", "tlsmlkem=1,http2client=0"},
		{"tlsmlkem=0,tlsmlkem=0,http2client=0", "tlsmlkem", "1", "tlsmlkem=1,http2client=0"},
		{"http2client=0", "tlsmlkem", "1", "http2client=0,tlsmlkem=1"},
	}
	for _, tc := range cases {
		got := setGodebugValue(tc.env, tc.key, tc.value)
		if got != tc.want {
			t.Errorf("setGodebugValue(%q, %q, %q) = %q, want %q", tc.env, tc.key, tc.value, got, tc.want)
		}
		if tc.key == "tlsmlkem" {
			if v := godebugValue(got, "tlsmlkem"); v != tc.value {
				t.Errorf("godebugValue(%q, tlsmlkem) = %q, want %q", got, v, tc.value)
			}
		}
	}
	if v := godebugValue("http2client=0", "tlsmlkem"); v != "" {
		t.Errorf("absent key = %q, want empty", v)
	}
}

// A TLS server that only accepts X25519MLKEM768 must work with the default
// (post-quantum on) client and fail when SetPostQuantum(false) turns the
// hybrid group off. This matches AdGuard's Post-quantum cryptography switch.
func TestSetPostQuantumTLSHandshake(t *testing.T) {
	orig, hadOrig := os.LookupEnv("GODEBUG")
	t.Cleanup(func() {
		if hadOrig {
			_ = os.Setenv("GODEBUG", orig)
		} else {
			_ = os.Unsetenv("GODEBUG")
		}
	})

	cert := newLoopCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvConf := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tc := tls.Server(c, srvConf)
				// The client result is what the test checks; just complete the
				// server side and close.
				_ = tc.Handshake()
				_ = tc.Close()
			}(c)
		}
	}()

	dial := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		d := &tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		}}
		c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return err
		}
		_ = c.Close()
		return nil
	}

	SetPostQuantum(true)
	if !PostQuantumEnabled() {
		t.Fatal("PostQuantumEnabled() = false after SetPostQuantum(true)")
	}
	if err := dial(); err != nil {
		t.Fatalf("handshake with post-quantum on: %v", err)
	}

	SetPostQuantum(false)
	if PostQuantumEnabled() {
		t.Fatal("PostQuantumEnabled() = true after SetPostQuantum(false)")
	}
	if got := os.Getenv("GODEBUG"); !strings.Contains(got, "tlsmlkem=0") {
		t.Fatalf("GODEBUG = %q, want tlsmlkem=0", got)
	}
	if err := dial(); err == nil {
		t.Fatal("handshake with post-quantum off succeeded against a PQC-only server, want failure")
	}

	// Idempotent: calling it again with the same value keeps other keys and a
	// single tlsmlkem entry.
	SetPostQuantum(false)
	if got := os.Getenv("GODEBUG"); strings.Count(got, "tlsmlkem=") != 1 {
		t.Fatalf("GODEBUG = %q, want one tlsmlkem entry", got)
	}

	SetPostQuantum(true)
	if err := dial(); err != nil {
		t.Fatalf("handshake after turning post-quantum back on: %v", err)
	}
}
