package pkt

import (
	"encoding/binary"
	"net/netip"
)

// TranslateFragNeeded converts an IPv4 ICMP Fragmentation Needed error to
// IPv6 Packet Too Big without modifying b. The four supplied addresses must
// be unzoned IPv6 global or link-local unicast addresses, with outerDst equal
// to quoteSrc. The outer hop limit accounts for one forwarding hop. The
// advertised MTU uses the received MTU and header size difference, or a
// fallback plateau for an old-style report (RFC 7915 §4.2). A positive
// nextHopMTU caps the result in IPv6 bytes before applying the IPv6 minimum.
// Zero specifies no additional limit.
//
// It returns nil for malformed or unsupported input, including a truncated
// UDP quote whose IPv4 checksum field is zero.
func TranslateFragNeeded(b []byte, outerSrc, outerDst, quoteSrc, quoteDst netip.Addr, nextHopMTU int) []byte {
	if outerDst != quoteSrc || nextHopMTU < 0 {
		return nil
	}
	for _, a := range [...]netip.Addr{outerSrc, outerDst, quoteDst} {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
			return nil
		}
	}
	r, ok := ParseRouted(b)
	if !ok || r.Quote == nil || !r.Flow.Src.Addr().Is4() ||
		b[8] <= 1 || b[20] != 3 || b[21] != 4 || b[24] != 0 || b[25] != 0 ||
		r.Quote[6]&0x40 == 0 {
		return nil
	}
	total := int(binary.BigEndian.Uint16(r.Quote[2:4]))
	mtu := int(binary.BigEndian.Uint16(b[26:28]))
	if mtu != 0 && (mtu < 68 || mtu >= total) {
		return nil
	}
	mtu = translatedFragMTU(mtu, total)
	if nextHopMTU > 0 {
		mtu = min(mtu, nextHopMTU)
	}
	mtu = max(ipv6MinMTU, mtu)

	l4 := r.Quote[20:]
	payloadLen := total - 20
	proto := r.Flow.Proto
	if proto == ProtoUDP && (int(binary.BigEndian.Uint16(l4[4:6])) != payloadLen ||
		binary.BigEndian.Uint16(l4[6:8]) == 0 && len(l4) < payloadLen) {
		return nil
	}
	if proto == ProtoTCP && (payloadLen < 20 ||
		len(l4) > 12 && (l4[12]>>4 < 5 || int(l4[12]>>4)*4 > payloadLen)) {
		return nil
	}
	if proto == ProtoICMP {
		proto = ProtoICMPv6
	}

	out := newICMPError6(outerSrc, outerDst, 2, 0, mtu, 40+len(l4))
	out[0], out[1], out[7] = 0x60|b[1]>>4, b[1]<<4, b[8]-1
	quote := out[48:]
	putIPv6Header(quote, quoteSrc, quoteDst, proto, payloadLen)
	quote[0], quote[1], quote[7] = 0x60|r.Quote[1]>>4, r.Quote[1]<<4, r.Quote[8]
	quotedL4 := quote[40:]
	copy(quotedL4, l4)

	pseudo := Pseudo6(quoteSrc, quoteDst, proto, payloadLen)
	switch proto {
	case ProtoUDP:
		sum := binary.BigEndian.Uint16(l4[6:8])
		if sum == 0 {
			sum = Checksum(l4, pseudo)
		} else {
			sum = translateTransportChecksum(sum, r.Flow, pseudo, payloadLen)
		}
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(quotedL4[6:8], sum)
	case ProtoTCP:
		if len(quotedL4) >= 18 {
			sum := translateTransportChecksum(binary.BigEndian.Uint16(l4[16:18]), r.Flow, pseudo, payloadLen)
			binary.BigEndian.PutUint16(quotedL4[16:18], sum)
		}
	case ProtoICMPv6:
		quotedL4[0] = 128
		if r.EchoReply {
			quotedL4[0] = 129
		}
		sum := adjust(binary.BigEndian.Uint16(l4[2:4]), l4[:2], quotedL4[:2])
		binary.BigEndian.PutUint16(quotedL4[2:4], foldChecksum(uint32(^sum)+pseudo))
	}
	setICMPChecksum(out[40:], outerSrc, outerDst)
	return out
}

func translateTransportChecksum(sum uint16, flow Flow, pseudo uint32, payloadLen int) uint16 {
	// Remove the folded IPv4 pseudo-header sum and add the IPv6 one.
	old := Pseudo6(flow.Src.Addr(), flow.Dst.Addr(), flow.Proto, payloadLen)
	return foldChecksum(uint32(^sum) + uint32(foldChecksum(old)) + pseudo)
}

func translatedFragMTU(mtu, total int) int {
	if mtu != 0 {
		return mtu + 20
	}
	// RFC 1191 §7 plateaus that can be below the IPv4 Total Length
	// and at least the IPv6 minimum.
	for _, plateau := range [...]int{32000, 17914, 8166, 4352, 2002, 1500, 1492} {
		if plateau < total {
			return plateau
		}
	}
	return ipv6MinMTU
}
