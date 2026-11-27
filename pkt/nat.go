package pkt

import (
	"encoding/binary"
	"net/netip"
)

// Packets with IPv6 extension headers are left untranslated.

// Flow is the transport identity of an IP packet: protocol and both
// endpoints (ports 0 for protocols without them, and for non-first IPv4
// fragments).
type Flow struct {
	Proto    uint8
	Src, Dst netip.AddrPort
}

// FlowOf reads pkt's flow; false when pkt is not an IP packet.
func FlowOf(pkt []byte) (Flow, bool) {
	h, ok := ParseIP(pkt)
	if !ok {
		return Flow{}, false
	}
	f := Flow{Proto: h.Proto}
	var sp, dp uint16
	if off := l4Offset(pkt); off > 0 && (h.Proto == ProtoTCP || h.Proto == ProtoUDP) && len(pkt) >= off+4 {
		sp, dp = binary.BigEndian.Uint16(pkt[off:]), binary.BigEndian.Uint16(pkt[off+2:])
	}
	f.Src, f.Dst = netip.AddrPortFrom(h.Src, sp), netip.AddrPortFrom(h.Dst, dp)
	return f, true
}

// l4Offset is the offset of pkt's transport header; 0 for a non-first
// IPv4 fragment or a malformed packet.
func l4Offset(pkt []byte) int {
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 || len(pkt) < ihl {
			return 0
		}
		return ihl
	case 6:
		return 40
	}
	return 0
}

// RewriteAddr replaces the destination (dst) or source address of pkt
// with to, of the same family, and updates the IPv4 header checksum and
// the TCP, UDP and ICMPv6 checksums incrementally (RFC 1624); false when
// pkt is not an IP packet of to's family.
func RewriteAddr(pkt []byte, dst bool, to netip.Addr) bool {
	h, ok := ParseIP(pkt)
	if !ok || h.Src.Is4() != to.Is4() {
		return false
	}
	var at int
	var nw []byte
	if to.Is4() {
		at = 12
		if dst {
			at = 16
		}
		a := to.As4()
		nw = a[:]
	} else {
		at = 8
		if dst {
			at = 24
		}
		a := to.As16()
		nw = a[:]
	}
	old := pkt[at : at+len(nw)]
	if off := l4Offset(pkt); off > 0 {
		var c int
		switch {
		case h.Proto == ProtoTCP && len(pkt) >= off+18:
			c = off + 16
		case h.Proto == ProtoUDP && len(pkt) >= off+8:
			c = off + 6
			if to.Is4() && binary.BigEndian.Uint16(pkt[c:]) == 0 {
				c = 0 // no UDP checksum (IPv4)
			}
		case h.Proto == ProtoICMPv6 && len(pkt) >= off+4:
			c = off + 2
		}
		if c > 0 {
			sum := adjust(binary.BigEndian.Uint16(pkt[c:]), old, nw)
			if sum == 0 && h.Proto == ProtoUDP {
				sum = 0xffff
			}
			binary.BigEndian.PutUint16(pkt[c:], sum)
		}
	}
	if to.Is4() {
		binary.BigEndian.PutUint16(pkt[10:12], adjust(binary.BigEndian.Uint16(pkt[10:12]), old, nw))
	}
	copy(old, nw)
	return true
}

// adjust is checksum sum updated for 16-bit words old replaced by nw
// (RFC 1624 eqn. 3).
func adjust(sum uint16, old, nw []byte) uint16 {
	x := uint32(^sum)
	for i := 0; i+1 < len(old); i += 2 {
		x += uint32(^binary.BigEndian.Uint16(old[i:])) & 0xffff
		x += uint32(binary.BigEndian.Uint16(nw[i:]))
	}
	return foldChecksum(x)
}

// UDPPayload is the source, destination and payload of a UDP packet
// (first fragment); false when pkt is not one.
func UDPPayload(pkt []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	h, ok := ParseIP(pkt)
	if !ok || h.Proto != ProtoUDP || h.Frag {
		return src, dst, nil, false
	}
	off := l4Offset(pkt)
	if off == 0 || len(pkt) < off+8 {
		return src, dst, nil, false
	}
	n := int(binary.BigEndian.Uint16(pkt[off+4:]))
	if n < 8 || off+n > len(pkt) {
		return src, dst, nil, false
	}
	src = netip.AddrPortFrom(h.Src, binary.BigEndian.Uint16(pkt[off:]))
	dst = netip.AddrPortFrom(h.Dst, binary.BigEndian.Uint16(pkt[off+2:]))
	return src, dst, pkt[off+8 : off+n], true
}

// UDPPacket builds the IP packet of one UDP datagram from src to dst
// (one family) with its checksum.
func UDPPacket(src, dst netip.AddrPort, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], payload)
	var sum uint32
	if src.Addr().Is4() {
		s, d := src.Addr().As4(), dst.Addr().As4()
		for i := 0; i < 4; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s[i:])) + uint32(binary.BigEndian.Uint16(d[i:]))
		}
		sum += uint32(len(u)) + ProtoUDP
	} else {
		sum = Pseudo6(src.Addr(), dst.Addr(), ProtoUDP, len(u))
	}
	c := Checksum(u, sum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	if src.Addr().Is4() {
		return IPv4Packet(src.Addr(), dst.Addr(), ProtoUDP, u)
	}
	return IPv6Packet(src.Addr(), dst.Addr(), ProtoUDP, u)
}
