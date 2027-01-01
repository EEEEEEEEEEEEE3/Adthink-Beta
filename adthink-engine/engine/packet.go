// Adthink Engine: IPv4/UDP DNS packet parsing and reply building for the TUN.
package engine

import (
	"encoding/binary"
	"net"
)

// queryPacket is one DNS query parsed out of an IPv4/UDP packet read from TUN.
type queryPacket struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
	payload []byte
}

// parseQuery extracts a UDP DNS query addressed to dnsIP:53 from a raw IPv4
// packet read from the TUN device. It returns ok=false for anything else
// (IPv6, fragments, non-UDP, other ports or addresses, malformed packets).
func parseQuery(pkt []byte, dnsIP [4]byte) (queryPacket, bool) {
	var q queryPacket
	if len(pkt) < 20 {
		return q, false
	}
	if pkt[0]>>4 != 4 {
		return q, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return q, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+8 || totalLen > len(pkt) {
		return q, false
	}
	// Drop fragmented packets (MF flag or non-zero fragment offset).
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return q, false
	}
	if pkt[9] != 17 { // UDP
		return q, false
	}
	copy(q.srcIP[:], pkt[12:16])
	copy(q.dstIP[:], pkt[16:20])
	if q.dstIP != dnsIP {
		return q, false
	}
	udp := pkt[ihl:totalLen]
	q.srcPort = binary.BigEndian.Uint16(udp[0:2])
	q.dstPort = binary.BigEndian.Uint16(udp[2:4])
	if q.dstPort != 53 {
		return q, false
	}
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < 8 || udpLen > len(udp) {
		return q, false
	}
	q.payload = append([]byte(nil), udp[8:udpLen]...)
	return q, true
}

// ipChecksum computes the RFC 1071 Internet checksum of an IPv4 header.
func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildReplyPacket builds the IPv4/UDP packet that carries payload (a DNS
// response) back to the client that sent q. The UDP checksum is 0, which is
// valid "no checksum" for UDP over IPv4 (RFC 768).
func buildReplyPacket(q queryPacket, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipTotal := 20 + udpLen
	out := make([]byte, ipTotal)

	// IPv4 header.
	out[0] = 0x45 // version 4, IHL 5
	out[1] = 0    // DSCP/ECN
	binary.BigEndian.PutUint16(out[2:4], uint16(ipTotal))
	binary.BigEndian.PutUint16(out[4:6], 0)
	binary.BigEndian.PutUint16(out[6:8], 0x4000) // DF
	out[8] = 64                                  // TTL
	out[9] = 17                                  // UDP
	copy(out[12:16], q.dstIP[:])                 // source = the DNS server address
	copy(out[16:20], q.srcIP[:])                 // destination = the client
	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))

	// UDP header + payload.
	udp := out[20:]
	binary.BigEndian.PutUint16(udp[0:2], q.dstPort) // source port = 53
	binary.BigEndian.PutUint16(udp[2:4], q.srcPort) // destination port = client port
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	// udp[6:8] (checksum) stays 0.
	copy(udp[8:], payload)
	return out
}

// ipv4ToArray converts a 4-byte IPv4 net.IP into a [4]byte.
func ipv4ToArray(ip net.IP) ([4]byte, bool) {
	var out [4]byte
	ip4 := ip.To4()
	if ip4 == nil {
		return out, false
	}
	copy(out[:], ip4)
	return out, true
}
