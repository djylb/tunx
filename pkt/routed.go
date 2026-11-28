package pkt

import (
	"encoding/binary"
	"net/netip"
)

// Routed is one unfragmented TCP, UDP or ICMP packet suitable for a
// constrained IP endpoint. For an ICMP error Flow describes its quote.
type Routed struct {
	Flow      Flow
	Quote     []byte
	EchoReply bool
	TCPStart  bool // SYN without ACK, RST or FIN
}

// ParseRouted checks packet boundaries and checksums before translation.
// IP options and extension headers can change routing or authenticate the
// original addresses. Only fixed IP headers are admitted here.
func ParseRouted(b []byte) (Routed, bool) {
	h, off, ok := routedHeader(b, false)
	if !ok {
		return Routed{}, false
	}
	l4 := b[off:]
	if !transportValid(h, l4) {
		return Routed{}, false
	}
	r, ok := routedFlow(b, h, off, false)
	if ok {
		return r, true
	}
	if len(l4) < 8 {
		return Routed{}, false
	}
	icmpError := h.Proto == ProtoICMP && (l4[0] == 3 || l4[0] == 11 || l4[0] == 12) ||
		h.Proto == ProtoICMPv6 && l4[0] >= 1 && l4[0] <= 4
	if !icmpError {
		return Routed{}, false
	}
	quote := l4[8:]
	inner, i, ok := routedHeader(quote, true)
	if !ok || inner.Src.Is4() != h.Src.Is4() || inner.Src != h.Dst {
		return Routed{}, false
	}
	total := 40 + int(binary.BigEndian.Uint16(quote[4:]))
	if inner.Src.Is4() {
		total = int(binary.BigEndian.Uint16(quote[2:]))
	}
	if len(quote) == total && !transportValid(inner, quote[i:]) || inner.Proto == ProtoTCP && len(quote) == i+17 {
		return Routed{}, false
	}
	r, ok = routedFlow(quote, inner, i, true)
	r.Quote = quote
	return r, ok
}

func routedHeader(b []byte, quote bool) (Header, int, bool) {
	h, ok := ParseIP(b)
	if !ok || h.Src.Is4In6() || h.Dst.Is4In6() {
		return h, 0, false
	}
	off := 40
	var n int
	if h.Src.Is4() {
		off = 20
		if b[0] != 0x45 || binary.BigEndian.Uint16(b[6:])&^uint16(0x4000) != 0 || Checksum(b[:off], 0) != 0 {
			return h, 0, false
		}
		n = int(binary.BigEndian.Uint16(b[2:]))
	} else {
		n = 40 + int(binary.BigEndian.Uint16(b[4:]))
	}
	return h, off, n >= off+8 && len(b) >= off+8 && (len(b) == n || quote && len(b) < n)
}

func transportValid(h Header, l4 []byte) bool {
	switch h.Proto {
	case ProtoUDP:
		if int(binary.BigEndian.Uint16(l4[4:])) != len(l4) {
			return false
		}
		if binary.BigEndian.Uint16(l4[6:]) == 0 {
			return h.Src.Is4()
		}
	case ProtoTCP:
		if len(l4) < 20 || l4[12]>>4 < 5 || int(l4[12]>>4)*4 > len(l4) {
			return false
		}
	case ProtoICMP:
		return h.Src.Is4() && Checksum(l4, 0) == 0
	case ProtoICMPv6:
		if !h.Src.Is6() {
			return false
		}
	default:
		return false
	}
	// The mapped-address marker contributes all ones twice, neutral in
	// one's-complement arithmetic, so Pseudo6 also sums IPv4 endpoints.
	sum := Pseudo6(h.Src, h.Dst, h.Proto, len(l4))
	return Checksum(l4, sum) == 0
}

func routedFlow(b []byte, h Header, off int, quote bool) (Routed, bool) {
	f, ok := FlowOf(b)
	if !ok {
		return Routed{}, false
	}
	switch h.Proto {
	case ProtoTCP, ProtoUDP:
		if quote && h.Proto == ProtoUDP && binary.BigEndian.Uint16(b[off+4:]) < 8 {
			return Routed{}, false
		}
		return Routed{Flow: f, TCPStart: h.Proto == ProtoTCP && !quote && b[off+13]&0x17 == 0x02}, true
	case ProtoICMP, ProtoICMPv6:
		l4 := b[off:]
		req, rep := byte(8), byte(0)
		if h.Src.Is6() {
			req, rep = 128, 129
		}
		if (h.Src.Is4() != (h.Proto == ProtoICMP)) || l4[1] != 0 || (l4[0] != req && l4[0] != rep) {
			return Routed{}, false
		}
		id, seq := binary.BigEndian.Uint16(l4[4:]), binary.BigEndian.Uint16(l4[6:])
		if l4[0] == rep {
			id, seq = seq, id
		}
		f.Src = netip.AddrPortFrom(h.Src, id)
		f.Dst = netip.AddrPortFrom(h.Dst, seq)
		return Routed{Flow: f, EchoReply: l4[0] == rep}, true
	}
	return Routed{}, false
}

// RewriteRouted rewrites the outer endpoint and, for a related ICMP
// error, the opposite endpoint of the quoted packet. ParseRouted must
// have validated b, including the available quoted transport bytes.
func RewriteRouted(b []byte, r Routed, dst bool, outer, inner netip.Addr) bool {
	if !RewriteAddr(b, dst, outer) {
		return false
	}
	if r.Quote == nil {
		return true
	}
	if !RewriteAddr(r.Quote, !dst, inner) {
		return false
	}
	h, _ := ParseIP(b)
	icmp := b[l4Offset(b):]
	icmp[2], icmp[3] = 0, 0
	var sum uint32
	if h.Src.Is6() {
		sum = Pseudo6(h.Src, h.Dst, ProtoICMPv6, len(icmp))
	}
	binary.BigEndian.PutUint16(icmp[2:], Checksum(icmp, sum))
	return true
}

// EthernetIP strips the link padding and checks that EtherType agrees with the header.
func EthernetIP(frame []byte, f Frame) ([]byte, Header, bool) {
	b := frame[f.L3Off:]
	h, ok := ParseIP(b)
	if !ok || f.IP == 0 || b[0]>>4 != f.IP {
		return nil, h, false
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if f.IP == 6 {
		n = 40 + int(binary.BigEndian.Uint16(b[4:]))
	}
	if n > len(b) || n < 20 {
		return nil, h, false
	}
	return b[:n], h, true
}

// FinishPartialChecksum completes a plain transport checksum marked partial
// by the kernel on a virtual NIC. The field must contain the pseudo-header
// seed for this exact packet. Call only for TP_STATUS_CSUMNOTREADY frames.
func FinishPartialChecksum(b []byte) bool {
	f, ok := ParseFrame(b)
	if !ok {
		return false
	}
	ip, h, ok := EthernetIP(b, f)
	if !ok {
		return false
	}
	_, off, ok := routedHeader(ip, false)
	if !ok {
		return false
	}
	l4 := ip[off:]
	var field int
	switch h.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return false
		}
		field = 16
	case ProtoUDP:
		if int(binary.BigEndian.Uint16(l4[4:])) != len(l4) {
			return false
		}
		field = 6
	case ProtoICMPv6:
		if !h.Src.Is6() {
			return false
		}
		field = 2
	default:
		return false
	}
	if binary.BigEndian.Uint16(l4[field:]) != ^Checksum(nil, Pseudo6(h.Src, h.Dst, h.Proto, len(l4))) {
		return false
	}
	sum := Checksum(l4, 0)
	if sum == 0 && h.Proto == ProtoUDP {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(l4[field:], sum)
	return true
}

// RewriteTCP rewrites the address/port pair of both sides of
// a previously validated unfragmented TCP packet.
func RewriteTCP(b []byte, r Routed, src, dst netip.AddrPort) bool {
	if r.Flow.Proto != ProtoTCP || r.Quote != nil || !src.IsValid() || !dst.IsValid() ||
		src.Addr().Is4() != r.Flow.Src.Addr().Is4() || dst.Addr().Is4() != r.Flow.Dst.Addr().Is4() {
		return false
	}
	off := 40
	if r.Flow.Src.Addr().Is4() {
		off = 20
	}
	if len(b) < off+20 || !RewriteAddr(b, false, src.Addr()) || !RewriteAddr(b, true, dst.Addr()) {
		return false
	}
	h := b[off:]
	var next [4]byte
	binary.BigEndian.PutUint16(next[:2], src.Port())
	binary.BigEndian.PutUint16(next[2:], dst.Port())
	binary.BigEndian.PutUint16(h[16:], adjust(binary.BigEndian.Uint16(h[16:]), h[:4], next[:]))
	copy(h[:4], next[:])
	return true
}
