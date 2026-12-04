package pkt

import (
	"encoding/binary"
	"net/netip"
)

// IP protocol numbers the guard and the ICMP replies use.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

const (
	ipv6MinMTU     = 1280
	maxICMPv6Quote = ipv6MinMTU - 40 - 8
)

// Header is the part of an IP packet the data plane looks at.
type Header struct {
	Src, Dst netip.Addr
	Proto    uint8
	// DstPort is the TCP/UDP destination port of a first fragment; 0
	// otherwise.
	DstPort uint16
	// DF: IPv4 don't-fragment set (IPv6 never fragments on path).
	DF bool
	// Frag: a non-first IPv4 fragment (no transport header).
	Frag bool
}

// ParseIP reads the header of an IPv4 or IPv6 packet; false when b is not
// one. IPv6 extension headers are not walked: Proto is the Next Header of
// the fixed header (ports read only for TCP/UDP directly after it).
func ParseIP(b []byte) (Header, bool) {
	var h Header
	if len(b) < 1 {
		return h, false
	}
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return h, false
		}
		h.Src = netip.AddrFrom4([4]byte(b[12:16]))
		h.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		h.Proto = b[9]
		fo := binary.BigEndian.Uint16(b[6:8])
		h.DF = fo&0x4000 != 0
		h.Frag = fo&0x1fff != 0
		if !h.Frag && (h.Proto == ProtoTCP || h.Proto == ProtoUDP) && len(b) >= ihl+4 {
			h.DstPort = binary.BigEndian.Uint16(b[ihl+2 : ihl+4])
		}
		return h, true
	case 6:
		if len(b) < 40 {
			return h, false
		}
		h.Src = netip.AddrFrom16([16]byte(b[8:24]))
		h.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		h.Proto = b[6]
		if (h.Proto == ProtoTCP || h.Proto == ProtoUDP) && len(b) >= 44 {
			h.DstPort = binary.BigEndian.Uint16(b[42:44])
		}
		return h, true
	}
	return h, false
}

// Unreachable returns a no-route ICMP error when the link cannot carry
// the packet's family. Never answer ICMP errors or neighbor discovery.
func Unreachable(b []byte) []byte {
	h, ok := ParseIP(b)
	if !ok || h.Frag || !h.Src.IsGlobalUnicast() || !h.Dst.IsGlobalUnicast() {
		return nil
	}
	if h.Src.Is4() {
		if h.Proto == ProtoICMP && (len(b) <= int(b[0]&15)*4 || isICMPError4(b)) {
			return nil
		}
		msg := make([]byte, 8+min(len(b), int(b[0]&15)*4+8))
		msg[0] = 3 // destination network unreachable
		copy(msg[8:], b)
		binary.BigEndian.PutUint16(msg[2:], Checksum(msg, 0))
		return IPv4Packet(h.Dst, h.Src, ProtoICMP, msg)
	}
	if h.Proto == ProtoICMPv6 && (len(b) < 41 || b[40] < 128 || b[40] >= 133 && b[40] <= 137) {
		return nil
	}
	msg := make([]byte, 8+min(len(b), maxICMPv6Quote))
	msg[0] = 1 // no route to destination
	copy(msg[8:], b)
	binary.BigEndian.PutUint16(msg[2:], Checksum(msg, Pseudo6(h.Dst, h.Src, ProtoICMPv6, len(msg))))
	return IPv6Packet(h.Dst, h.Src, ProtoICMPv6, msg)
}

// TooBig returns the ICMP reply for packet p that exceeds mtu: IPv4 "fragmentation needed" (type 3 code 4) when DF is set,
// IPv6 "Packet Too Big"; nil when none is due (IPv4 without DF: the packet
// is dropped silently, or p is not IP). The reply comes from p's
// destination, as from a router on the path, and quotes as much of p as
// the minimum MTU allows.
func TooBig(p []byte, mtu int) []byte {
	h, ok := ParseIP(p)
	if !ok {
		return nil
	}
	if h.Src.Is4() {
		if !h.DF || h.Proto == ProtoICMP && isICMPError4(p) {
			return nil
		}
		q := p[:min(len(p), int(p[0]&0x0f)*4+8)] // header + 8 bytes (RFC 792)
		icmp := make([]byte, 8+len(q))
		icmp[0], icmp[1] = 3, 4
		binary.BigEndian.PutUint16(icmp[6:8], uint16(min(mtu, 0xffff)))
		copy(icmp[8:], q)
		setICMPChecksum(icmp, h.Dst, h.Src)
		return IPv4Packet(h.Dst, h.Src, ProtoICMP, icmp)
	}
	if h.Proto == ProtoICMPv6 && len(p) > 40 && p[40] < 128 {
		return nil // never answer an ICMPv6 error
	}
	b := newPacketTooBig6(h.Dst, h.Src, mtu, len(p))
	copy(b[48:], p)
	setICMPChecksum(b[40:], h.Dst, h.Src)
	return b
}

func newPacketTooBig6(src, dst netip.Addr, mtu, quoteLen int) []byte {
	b := make([]byte, 40+8+min(quoteLen, maxICMPv6Quote))
	putIPv6Header(b, src, dst, ProtoICMPv6, len(b)-40)
	b[40] = 2
	binary.BigEndian.PutUint32(b[44:48], uint32(mtu))
	return b
}

func isICMPError4(p []byte) bool {
	ihl := int(p[0]&0x0f) * 4
	if len(p) <= ihl {
		return false
	}
	switch p[ihl] {
	case 3, 4, 5, 11, 12:
		return true
	}
	return false
}

// IPv4Packet builds an IPv4 packet from src to dst carrying payload as
// protocol proto (no options, TTL 64, header checksum set).
func IPv4Packet(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	b[0], b[8], b[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:12], Checksum(b[:20], 0))
	copy(b[20:], payload)
	return b
}

// IPv6Packet builds an IPv6 packet from src to dst carrying payload as
// next header proto (hop limit 64).
func IPv6Packet(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	putIPv6Header(b, src, dst, proto, len(payload))
	copy(b[40:], payload)
	return b
}

func putIPv6Header(b []byte, src, dst netip.Addr, proto uint8, payloadLen int) {
	b[0], b[6], b[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(b[4:6], uint16(payloadLen))
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
}

// Pseudo6 is the sum of the IPv6 pseudo header.
func Pseudo6(src, dst netip.Addr, proto uint8, n int) uint32 {
	var sum uint32
	s, d := src.As16(), dst.As16()
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(s[i:])) + uint32(binary.BigEndian.Uint16(d[i:]))
	}
	return sum + uint32(n) + uint32(proto)
}

func setICMPChecksum(icmp []byte, src, dst netip.Addr) {
	clear(icmp[2:4])
	var sum uint32
	if src.Is6() {
		sum = Pseudo6(src, dst, ProtoICMPv6, len(icmp))
	}
	binary.BigEndian.PutUint16(icmp[2:4], Checksum(icmp, sum))
}

// Checksum is the Internet Checksum of b with an initial sum.
func Checksum(b []byte, sum uint32) uint16 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return foldChecksum(sum)
}

func foldChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
