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

func ExampleRewriteTCP() {
	src := netip.MustParseAddrPort("192.0.2.1:40000")
	dst := netip.MustParseAddrPort("198.51.100.2:443")
	b := tcpPacket(src, dst, 0x02, nil) // a SYN with valid checksums
	r, ok := pkt.ParseRouted(b)
	if !ok {
		return
	}
	next := netip.MustParseAddrPort("10.0.0.7:1025")
	if pkt.RewriteTCP(b, r, next, dst) {
		after, _ := pkt.ParseRouted(b) // the checksums are valid again
		fmt.Println(after.Flow.Src, "to", after.Flow.Dst)
	}
	// Output:
	// 10.0.0.7:1025 to 198.51.100.2:443
}
