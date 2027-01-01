package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const loopbackAnswerIP = "93.184.216.34"

// newLoopCert creates a self-signed TLS certificate for localhost/127.0.0.1.
func newLoopCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func loopbackAnswer(q *dns.Msg) (*dns.Msg, error) {
	if len(q.Question) == 0 {
		return nil, fmt.Errorf("query has no question")
	}
	resp := new(dns.Msg)
	resp.SetReply(q)
	resp.Authoritative = true
	if q.Question[0].Qtype == dns.TypeA {
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(loopbackAnswerIP).To4(),
		}}
	}
	return resp, nil
}

// startLoopbackDoQ starts a local RFC 9250 DoQ server (ALPN "doq").
func startLoopbackDoQ(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := quic.Listen(pc, tlsConf, &quic.Config{})
	if err != nil {
		_ = pc.Close()
		t.Fatalf("quic listen: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = pc.Close()
	})

	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(conn *quic.Conn) {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func(stream *quic.Stream) {
						defer stream.Close()
						var lenBuf [2]byte
						if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
							return
						}
						n := binary.BigEndian.Uint16(lenBuf[:])
						if n == 0 {
							return
						}
						buf := make([]byte, n)
						if _, err := io.ReadFull(stream, buf); err != nil {
							return
						}
						q := new(dns.Msg)
						if err := q.Unpack(buf); err != nil {
							return
						}
						resp, err := loopbackAnswer(q)
						if err != nil {
							return
						}
						resp.Id = 0
						wire, err := resp.Pack()
						if err != nil {
							return
						}
						out := make([]byte, 2+len(wire))
						binary.BigEndian.PutUint16(out[:2], uint16(len(wire)))
						copy(out[2:], wire)
						_, _ = stream.Write(out)
					}(stream)
				}
			}(conn)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// startLoopbackDoH3 starts a local HTTP/3 DoH server (ALPN "h3").
func startLoopbackDoH3(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		var buf []byte
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, dns.MaxMsgSize+1))
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			buf = body
		} else {
			raw := r.URL.Query().Get("dns")
			b, err := base64.RawURLEncoding.DecodeString(raw)
			if err != nil {
				http.Error(w, "bad dns param", http.StatusBadRequest)
				return
			}
			buf = b
		}
		q := new(dns.Msg)
		if err := q.Unpack(buf); err != nil {
			http.Error(w, "bad dns message", http.StatusBadRequest)
			return
		}
		resp, err := loopbackAnswer(q)
		if err != nil {
			http.Error(w, "cannot answer", http.StatusBadRequest)
			return
		}
		resp.Id = 0
		wire, err := resp.Pack()
		if err != nil {
			http.Error(w, "cannot pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wire)
	})
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		}),
		Handler: mux,
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	go func() { _ = srv.Serve(pc) }()
	return port
}

// TestLoopbackDoQViaDnsproxy proves that the engine resolves a DNS query
// through AdGuard dnsproxy's quic:// (DoQ, RFC 9250) upstream against a local
// QUIC server. insecure=true is used because the test server has a self-signed
// certificate.
func TestLoopbackDoQViaDnsproxy(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	cert := newLoopCert(t)
	port := startLoopbackDoQ(t, cert)
	url := fmt.Sprintf("quic://127.0.0.1:%d", port)
	if err := SetUpstreams(url, "fastest", 5000, false, true); err != nil {
		t.Fatalf("SetUpstreams(%s): %v", url, err)
	}

	resp := mustProcess(t, "loop.example", dns.TypeA, 0x4242)
	if resp.Id != 0x4242 {
		t.Fatalf("response id = %#x, want 0x4242", resp.Id)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != loopbackAnswerIP {
		t.Fatalf("A = %s, want %s", got, loopbackAnswerIP)
	}
	e := parseLog(t)[0]
	if e.Result != "ok" || e.Domain != "loop.example" {
		t.Fatalf("log entry = %+v", e)
	}
}

// TestLoopbackDoH3ViaDnsproxy proves that the engine resolves a DNS query
// through AdGuard dnsproxy's h3:// (DoH3, HTTP/3 only, no TCP fallback)
// upstream against a local HTTP/3 server.
func TestLoopbackDoH3ViaDnsproxy(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	cert := newLoopCert(t)
	port := startLoopbackDoH3(t, cert)
	url := fmt.Sprintf("h3://127.0.0.1:%d/dns-query", port)
	if err := SetUpstreams(url, "fastest", 5000, false, true); err != nil {
		t.Fatalf("SetUpstreams(%s): %v", url, err)
	}

	resp := mustProcess(t, "loop-h3.example", dns.TypeA, 0x5151)
	if resp.Id != 0x5151 {
		t.Fatalf("response id = %#x, want 0x5151", resp.Id)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != loopbackAnswerIP {
		t.Fatalf("A = %s, want %s", got, loopbackAnswerIP)
	}
	e := parseLog(t)[0]
	if e.Result != "ok" || e.Domain != "loop-h3.example" {
		t.Fatalf("log entry = %+v", e)
	}
}
