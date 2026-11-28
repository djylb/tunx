package pkt_test

import (
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

var (
	macHost   = pkt.MAC{0x02, 0, 0, 0, 0, 0x0a}
	macServer = pkt.MAC{0x02, 0, 0, 0, 0, 0x0b}
	addr4A    = netip.MustParseAddr("192.0.2.10")
	addr4B    = netip.MustParseAddr("198.51.100.20")
	addr6A    = netip.MustParseAddr("2001:db8::10")
	addr6B    = netip.MustParseAddr("2001:db8::20")
)

// parse decodes the Ethernet header of b and fails the test when it is invalid.
func parse(t *testing.T, b []byte) pkt.Frame {
	t.Helper()
	f, ok := pkt.ParseFrame(b)
	if !ok {
		t.Fatalf("frame %x does not parse", b)
	}
	return f
}

// udpEth wraps one UDP datagram in an Ethernet frame of its address family.
func udpEth(dst, src pkt.MAC, from, to netip.AddrPort, payload []byte) []byte {
	et := uint16(pkt.EtherIPv4)
	if from.Addr().Is6() {
		et = pkt.EtherIPv6
	}
	return pkt.EthFrame(dst, src, et, pkt.UDPPacket(from, to, payload))
}

// icmpv6 builds an IPv6 ICMPv6 packet with a valid checksum.
func icmpv6(src, dst netip.Addr, hop byte, icmp []byte) []byte {
	icmp[2], icmp[3] = 0, 0
	c := pkt.Checksum(icmp, pkt.Pseudo6(src, dst, pkt.ProtoICMPv6, len(icmp)))
	icmp[2], icmp[3] = byte(c>>8), byte(c)
	p := pkt.IPv6Packet(src, dst, pkt.ProtoICMPv6, icmp)
	p[7] = hop
	return p
}
