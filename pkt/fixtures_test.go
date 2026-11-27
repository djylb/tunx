package pkt

import (
	"encoding/binary"
	"net/netip"
)

// testSYNPacket builds an IP packet carrying a TCP SYN and MSS option.
func testSYNPacket(v6 bool, mss uint16, flags byte) []byte {
	tcp := make([]byte, 24)
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 6 << 4
	tcp[13] = flags
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:24], mss)
	var ip []byte
	if v6 {
		s, d := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
		binary.BigEndian.PutUint16(tcp[16:], Checksum(tcp, Pseudo6(s, d, 6, len(tcp))))
		ip = IPv6Packet(s, d, 6, tcp)
	} else {
		s, d := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
		binary.BigEndian.PutUint16(tcp[16:], Checksum(tcp, testPseudo4(s, d, 6, len(tcp))))
		ip = IPv4Packet(s, d, 6, tcp)
	}
	return ip
}

// testPseudo4 sums the IPv4 transport pseudo header.
func testPseudo4(s, d netip.Addr, proto uint8, n int) uint32 {
	a, b := s.As4(), d.As4()
	return uint32(binary.BigEndian.Uint16(a[0:])) + uint32(binary.BigEndian.Uint16(a[2:])) +
		uint32(binary.BigEndian.Uint16(b[0:])) + uint32(binary.BigEndian.Uint16(b[2:])) + uint32(proto) + uint32(n)
}

// tagged wraps an IP packet in Ethernet with tags and optionally PPPoE.
func tagged(dst, src [6]byte, tags int, pppoe, v6 bool, ip []byte) []byte {
	b := append(append([]byte{}, dst[:]...), src[:]...)
	for i := range tags {
		et := uint16(0x8100)
		if i == 0 && tags == 2 {
			et = 0x88a8
		}
		b = binary.BigEndian.AppendUint16(b, et)
		b = binary.BigEndian.AppendUint16(b, 7)
	}
	et, proto := uint16(0x0800), uint16(0x0021)
	if v6 {
		et, proto = 0x86dd, 0x0057
	}
	if pppoe {
		b = binary.BigEndian.AppendUint16(b, 0x8864)
		b = append(b, 0x11, 0, 0, 1)
		b = binary.BigEndian.AppendUint16(b, uint16(len(ip)+2))
		b = binary.BigEndian.AppendUint16(b, proto)
	} else {
		b = binary.BigEndian.AppendUint16(b, et)
	}
	return append(b, ip...)
}
