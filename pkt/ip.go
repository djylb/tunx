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
		if len(b) < 20 {
			return h, false
		}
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

// UnreachableReason identifies the cause of a destination unreachable error.
type UnreachableReason uint8

// Destination unreachable reasons for IPv4 and IPv6.
const (
	NetworkUnreachable UnreachableReason = iota
	HostUnreachable
	PortUnreachable
	AdministrativelyProhibited
)

// Unreachable returns a destination unreachable reply from the original
// destination, quoting up to 548 IPv4 or 1232 IPv6 bytes (RFC 1812, RFC 4443).
// It returns nil for unknown reasons, invalid headers, ICMP errors, neighbor
// discovery, non-first fragments and addresses outside global or link-local unicast.
// The caller must exclude subnet-directed and link-layer broadcasts, which
// cannot be recognized from a bare IP packet alone.
func Unreachable(b []byte, reason UnreachableReason) []byte {
	var code4, code6 byte
	switch reason {
	case NetworkUnreachable:
	case HostUnreachable:
		code4, code6 = 1, 3
	case PortUnreachable:
		code4, code6 = 3, 4
	case AdministrativelyProhibited:
		code4, code6 = 13, 1
	default:
		return nil
	}
	return icmpError(b, code4, 1, code6, 0)
}

// Reset returns the TCP RST that refuses segment b (RFC 9293 §3.10.7.1),
// sent from b's destination to its source: it carries b's acknowledgment
// number as its sequence number when b has ACK set, and otherwise
// acknowledges b's sequence space. It returns nil when b is not a TCP
// segment, is itself a RST, has non-unicast addresses, or is a fragment
// without ACK (its length is unknown).
func Reset(b []byte) []byte {
	h, l4, ok := replyable(b)
	if !ok || l4.Proto != ProtoTCP || ipLen(b) < l4.Off+20 {
		return nil
	}
	in := b[l4.Off:ipLen(b)]
	doff := int(in[12]>>4) * 4
	flags := in[13]
	if flags&flagRST != 0 || doff < 20 || len(in) < doff {
		return nil
	}
	seg := make([]byte, 20)
	copy(seg[0:2], in[2:4])
	copy(seg[2:4], in[0:2])
	seg[12] = 5 << 4
	if flags&flagACK != 0 {
		copy(seg[4:8], in[8:12])
		seg[13] = flagRST
	} else {
		if l4.Fragment || h.Src.Is4() && b[6]&0x20 != 0 {
			return nil
		}
		n := uint32(len(in) - doff)
		if flags&flagSYN != 0 {
			n++
		}
		if flags&flagFIN != 0 {
			n++
		}
		binary.BigEndian.PutUint32(seg[8:12], binary.BigEndian.Uint32(in[4:8])+n)
		seg[13] = flagRST | flagACK
	}
	if h.Src.Is4() {
		binary.BigEndian.PutUint16(seg[16:], Checksum(seg, pseudo4(h.Dst, h.Src, ProtoTCP, len(seg))))
		return IPv4Packet(h.Dst, h.Src, ProtoTCP, seg)
	}
	binary.BigEndian.PutUint16(seg[16:], Checksum(seg, Pseudo6(h.Dst, h.Src, ProtoTCP, len(seg))))
	return IPv6Packet(h.Dst, h.Src, ProtoTCP, seg)
}

// Reject returns the refusal a host gives for a packet policy forbids: a
// TCP RST for a TCP segment, an administratively prohibited error
// otherwise; nil where neither is due (see Reset and Unreachable), which
// includes a TCP RST.
func Reject(b []byte) []byte {
	if r := Reset(b); r != nil {
		return r
	}
	if l4 := ipTransport(b); l4.OK && l4.Proto == ProtoTCP {
		return nil // a RST or a truncated segment: never answered
	}
	return Unreachable(b, AdministrativelyProhibited)
}

// TCP flags.
const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10
)

func replyAddress(a netip.Addr) bool {
	return a.IsGlobalUnicast() || a.IsLinkLocalUnicast()
}

// replyable reads b for a reply from its destination: a unicast first
// fragment that is not an ICMP error or neighbor discovery.
func replyable(b []byte) (Header, L4, bool) {
	h, ok := ParseIP(b)
	if !ok || h.Src.Is4In6() || h.Dst.Is4In6() {
		return h, L4{}, false
	}
	b = b[:ipLen(b)]
	l4 := ipTransport(b)
	if !l4.OK || !l4.First || !replyAddress(h.Src) || !replyAddress(h.Dst) {
		return h, l4, false
	}
	switch l4.Proto {
	case ProtoICMP:
		if h.Src.Is4() && (len(b) <= l4.Off || isICMPError4(b)) {
			return h, l4, false
		}
	case ProtoICMPv6:
		if h.Src.Is6() && (len(b) <= l4.Off || b[l4.Off] < 128 || b[l4.Off] >= 133 && b[l4.Off] <= 137) {
			return h, l4, false
		}
	}
	return h, l4, true
}

// ipLen is the length of IP packet b by its header, at most len(b).
func ipLen(b []byte) int {
	if b[0]>>4 == 4 {
		return min(int(binary.BigEndian.Uint16(b[2:4])), len(b))
	}
	return min(40+int(binary.BigEndian.Uint16(b[4:6])), len(b))
}

// ipTransport is Transport for a bare IP packet.
func ipTransport(b []byte) L4 {
	if len(b) == 0 {
		return L4{}
	}
	return Transport(b, Frame{IP: b[0] >> 4})
}

func pseudo4(src, dst netip.Addr, proto uint8, n int) uint32 {
	s, d := src.As4(), dst.As4()
	return uint32(binary.BigEndian.Uint16(s[:2])) + uint32(binary.BigEndian.Uint16(s[2:])) +
		uint32(binary.BigEndian.Uint16(d[:2])) + uint32(binary.BigEndian.Uint16(d[2:])) + uint32(proto) + uint32(n)
}

// TooBig returns the ICMP reply for packet p that exceeds mtu: IPv4 "fragmentation needed" (type 3 code 4) when DF is set,
// IPv6 "Packet Too Big"; nil when none is due (IPv4 without DF: the packet
// is dropped silently, or p is not IP). The reply comes from p's
// destination, as from a router on the path, and quotes as much of p as
// the minimum MTU allows.
func TooBig(p []byte, mtu int) []byte {
	return icmpError(p, 4, 2, 0, mtu)
}

func icmpError(p []byte, code4, typ6, code6 byte, mtu int) []byte {
	h, _, ok := replyable(p)
	if !ok {
		return nil
	}
	p = p[:ipLen(p)]
	if h.Src.Is4() {
		if code4 == 4 && !h.DF {
			return nil
		}
		msg := make([]byte, 8+min(len(p), 576-20-8))
		msg[0], msg[1] = 3, code4
		binary.BigEndian.PutUint16(msg[6:8], uint16(min(mtu, 0xffff)))
		copy(msg[8:], p)
		setICMPChecksum(msg, h.Dst, h.Src)
		return IPv4Packet(h.Dst, h.Src, ProtoICMP, msg)
	}
	b := newICMPError6(h.Dst, h.Src, typ6, code6, mtu, len(p))
	copy(b[48:], p)
	setICMPChecksum(b[40:], h.Dst, h.Src)
	return b
}

func newICMPError6(src, dst netip.Addr, typ, code byte, mtu, quoteLen int) []byte {
	b := make([]byte, 40+8+min(quoteLen, maxICMPv6Quote))
	putIPv6Header(b, src, dst, ProtoICMPv6, len(b)-40)
	b[40], b[41] = typ, code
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
