package pkt_test

import (
	"fmt"
	"net/netip"

	"github.com/djylb/tunx/pkt"
)

func ExampleParseIP() {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("192.0.2.2")
	// A UDP header with source port 1234, destination port 53 and no payload.
	udp := []byte{0x04, 0xd2, 0, 53, 0, 8, 0, 0}
	header, ok := pkt.ParseIP(pkt.IPv4Packet(src, dst, pkt.ProtoUDP, udp))
	if ok {
		fmt.Printf("%s to %s port %d\n", header.Src, header.Dst, header.DstPort)
	}
	// Output:
	// 192.0.2.1 to 192.0.2.2 port 53
}
