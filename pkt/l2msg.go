package pkt

import (
	"encoding/binary"
	"net/netip"
)

var (
	// BroadcastMAC is the Ethernet broadcast address.
	BroadcastMAC = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	// AllNodesMAC is the all-nodes IPv6 multicast MAC (33:33:00:00:00:01).
	AllNodesMAC = MAC{0x33, 0x33, 0, 0, 0, 1}
	// AllNodes is the all-nodes IPv6 multicast address (ff02::1).
	AllNodes = netip.MustParseAddr("ff02::1")
)

// EthFrame builds an Ethernet frame from src to dst with EtherType etype
// and payload.
func EthFrame(dst, src MAC, etype uint16, payload []byte) []byte {
	b := make([]byte, EthHeader+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], etype)
	copy(b[EthHeader:], payload)
	return b
}

// ARPPacket is an Ethernet/IPv4 ARP message.
func ARPPacket(op uint16, sha MAC, spa netip.Addr, tha MAC, tpa netip.Addr) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:2], 1)
	binary.BigEndian.PutUint16(p[2:4], EtherIPv4)
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:8], op)
	s, t := spa.As4(), tpa.As4()
	copy(p[8:14], sha[:])
	copy(p[14:18], s[:])
	copy(p[18:24], tha[:])
	copy(p[24:28], t[:])
	return p
}

// GratuitousARP announces a (request form, sender = target = a).
func GratuitousARP(m MAC, a netip.Addr) []byte {
	return EthFrame(BroadcastMAC, m, EtherARP, ARPPacket(1, m, a, MAC{}, a))
}

// NeighborAdvert is an NA for target from src to dst with flags (the
// router/solicited/override bits) and the target link-layer address m.
func NeighborAdvert(m, dstMAC MAC, src, dst, target netip.Addr, flags byte) []byte {
	icmp := make([]byte, 32)
	icmp[0] = 136
	icmp[4] = flags
	t := target.As16()
	copy(icmp[8:24], t[:])
	icmp[24], icmp[25] = 2, 1 // target link-layer address
	copy(icmp[26:32], m[:])
	binary.BigEndian.PutUint16(icmp[2:4], Checksum(icmp, Pseudo6(src, dst, ProtoICMPv6, len(icmp))))
	p := IPv6Packet(src, dst, ProtoICMPv6, icmp)
	p[7] = 255 // hop limit of ND
	return EthFrame(dstMAC, m, EtherIPv6, p)
}

// UnsolicitedNA announces a to all nodes (override set).
func UnsolicitedNA(m MAC, a netip.Addr) []byte {
	return NeighborAdvert(m, AllNodesMAC, a, AllNodes, a, 0x20)
}

// UDP4Frame is an Ethernet/IPv4/UDP frame with its checksums.
func UDP4Frame(dstMAC, srcMAC MAC, src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], payload)
	s, d := src.As4(), dst.As4()
	sum := uint32(binary.BigEndian.Uint16(s[0:])) + uint32(binary.BigEndian.Uint16(s[2:])) +
		uint32(binary.BigEndian.Uint16(d[0:])) + uint32(binary.BigEndian.Uint16(d[2:])) + ProtoUDP + uint32(len(u))
	c := Checksum(u, sum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], c)
	return EthFrame(dstMAC, srcMAC, EtherIPv4, IPv4Packet(src, dst, ProtoUDP, u))
}
