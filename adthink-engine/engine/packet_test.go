package engine

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/miekg/dns"
)

// buildRawDNSQuery builds an IPv4/UDP packet carrying a DNS query from
// srcIP:srcPort to dstIP:53.
func buildRawDNSQuery(t *testing.T, id uint16, name string, qtype uint16, srcIP [4]byte, srcPort uint16, dstIP [4]byte) []byte {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.Id = id
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	udpLen := 8 + len(wire)
	total := 20 + udpLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], wire)
	return pkt
}

func TestParseQueryAndBuildReply(t *testing.T) {
	dnsIP := [4]byte{10, 111, 222, 2}
	srcIP := [4]byte{10, 111, 222, 1}
	const srcPort = 41234
	pkt := buildRawDNSQuery(t, 0xbeef, "example.com", dns.TypeA, srcIP, srcPort, dnsIP)

	q, ok := parseQuery(pkt, dnsIP)
	if !ok {
		t.Fatal("parseQuery rejected a valid query")
	}
	if q.srcIP != srcIP || q.dstIP != dnsIP || q.srcPort != srcPort || q.dstPort != 53 {
		t.Fatalf("parsed addresses/ports wrong: %+v", q)
	}
	orig := new(dns.Msg)
	if err := orig.Unpack(q.payload); err != nil {
		t.Fatalf("payload is not DNS: %v", err)
	}
	if orig.Id != 0xbeef || len(orig.Question) != 1 || orig.Question[0].Name != "example.com." {
		t.Fatalf("parsed DNS query wrong: %v", orig)
	}

	respWire := []byte("fake-dns-response")
	reply := buildReplyPacket(q, respWire)
	if len(reply) != 20+8+len(respWire) {
		t.Fatalf("reply length = %d, want %d", len(reply), 20+8+len(respWire))
	}
	if reply[0]>>4 != 4 {
		t.Fatal("reply is not IPv4")
	}
	ihl := int(reply[0]&0x0f) * 4
	if ihl != 20 {
		t.Fatalf("reply IHL = %d, want 20", ihl)
	}
	if got := binary.BigEndian.Uint16(reply[2:4]); int(got) != len(reply) {
		t.Fatalf("reply total length field = %d, want %d", got, len(reply))
	}
	if reply[8] != 64 || reply[9] != 17 {
		t.Fatalf("reply ttl/proto = %d/%d, want 64/17", reply[8], reply[9])
	}
	// Header checksum over the header including the checksum field must be 0.
	if ipChecksum(reply[:20]) != 0 {
		t.Fatalf("reply IPv4 header checksum invalid (sum=%#x)", ipChecksum(reply[:20]))
	}
	var rsrc, rdst [4]byte
	copy(rsrc[:], reply[12:16])
	copy(rdst[:], reply[16:20])
	if rsrc != dnsIP || rdst != srcIP {
		t.Fatalf("reply src/dst = %v/%v, want %v/%v", rsrc, rdst, dnsIP, srcIP)
	}
	udp := reply[ihl:]
	if got := binary.BigEndian.Uint16(udp[0:2]); got != 53 {
		t.Fatalf("reply UDP src port = %d, want 53", got)
	}
	if got := binary.BigEndian.Uint16(udp[2:4]); got != srcPort {
		t.Fatalf("reply UDP dst port = %d, want %d", got, srcPort)
	}
	if got := binary.BigEndian.Uint16(udp[4:6]); int(got) != 8+len(respWire) {
		t.Fatalf("reply UDP length = %d, want %d", got, 8+len(respWire))
	}
	if string(udp[8:]) != string(respWire) {
		t.Fatalf("reply payload = %q, want %q", udp[8:], respWire)
	}
}

func TestParseQueryRejectsOtherPackets(t *testing.T) {
	dnsIP := [4]byte{10, 111, 222, 2}
	srcIP := [4]byte{10, 111, 222, 1}
	valid := buildRawDNSQuery(t, 1, "example.com", dns.TypeA, srcIP, 5000, dnsIP)

	cases := []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"short", func(p []byte) []byte { return p[:12] }},
		{"ipv6 version", func(p []byte) []byte { q := clone(p); q[0] = 0x60; return q }},
		{"tcp", func(p []byte) []byte { q := clone(p); q[9] = 6; return q }},
		{"other dst ip", func(p []byte) []byte { q := clone(p); q[16] = 8; return q }},
		{"other dst port", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[22:24], 5353)
			return q
		}},
		{"fragment MF", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[6:8], 0x2000)
			return q
		}},
		{"fragment offset", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[6:8], 0x0008)
			return q
		}},
		{"bad total length", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[2:4], 10)
			return q
		}},
		{"total length beyond packet", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[2:4], uint16(len(p)+10))
			return q
		}},
		{"bad udp length", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[24:26], 4)
			return q
		}},
		{"udp length beyond packet", func(p []byte) []byte {
			q := clone(p)
			binary.BigEndian.PutUint16(q[24:26], uint16(len(p)))
			return q
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := parseQuery(tc.mut(valid), dnsIP); ok {
				t.Fatalf("parseQuery accepted %s packet", tc.name)
			}
		})
	}
}

func clone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func TestIPv4ToArray(t *testing.T) {
	if _, ok := ipv4ToArray(net.ParseIP("10.111.222.2")); !ok {
		t.Fatal("valid IPv4 rejected")
	}
	if _, ok := ipv4ToArray(net.ParseIP("::1")); ok {
		t.Fatal("IPv6 accepted as IPv4")
	}
	if _, ok := ipv4ToArray(nil); ok {
		t.Fatal("nil accepted as IPv4")
	}
}
