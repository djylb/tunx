package pkt_test

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

func TestIsLinkLocalGroup(t *testing.T) {
	for _, c := range []struct {
		name string
		mac  pkt.MAC
		want bool
	}{
		{"STP", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0}, true},
		{"LACP", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0x02}, true},
		{"LLDP", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0x0e}, true},
		{"last reserved", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0x0f}, true},
		{"first beyond", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0x10}, false},
		{"GVRP range", pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0x21}, false},
		{"fourth byte", pkt.MAC{0x01, 0x80, 0xc2, 1, 0, 0}, false},
		{"fifth byte", pkt.MAC{0x01, 0x80, 0xc2, 0, 1, 0}, false},
		{"other prefix", pkt.MAC{0x01, 0x80, 0xc3, 0, 0, 0}, false},
		{"IPv4 multicast", pkt.MAC{0x01, 0x00, 0x5e, 0, 0, 1}, false},
		{"IPv6 multicast", pkt.AllNodesMAC, false},
		{"broadcast", pkt.BroadcastMAC, false},
		{"unicast", macHost, false},
		{"zero", pkt.MAC{}, false},
	} {
		if got := pkt.IsLinkLocalGroup(c.mac); got != c.want {
			t.Errorf("%s %x: got %v, want %v", c.name, c.mac, got, c.want)
		}
	}
}

func ExampleIsLinkLocalGroup() {
	stp := pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0}
	fmt.Println(pkt.IsLinkLocalGroup(stp), pkt.IsLinkLocalGroup(pkt.BroadcastMAC))
	// Output: true false
}

func TestIsControl(t *testing.T) {
	udp4 := func(sport, dport uint16) []byte {
		return udpEth(pkt.BroadcastMAC, macHost, netip.AddrPortFrom(addr4A, sport), netip.AddrPortFrom(netip.MustParseAddr("255.255.255.255"), dport), make([]byte, 8))
	}
	udp6 := func(sport, dport uint16) []byte {
		return udpEth(pkt.AllNodesMAC, macHost, netip.AddrPortFrom(addr6A, sport), netip.AddrPortFrom(pkt.AllNodes, dport), make([]byte, 8))
	}
	ip4 := func(proto uint8, payload []byte) []byte {
		return pkt.EthFrame(pkt.BroadcastMAC, macHost, pkt.EtherIPv4, pkt.IPv4Packet(addr4A, addr4B, proto, payload))
	}
	nonFirst := ip4(pkt.ProtoUDP, []byte{0, 68, 0, 67, 0, 8, 0, 0})
	binary.BigEndian.PutUint16(nonFirst[pkt.EthHeader+6:], 1) // fragment offset 8 bytes
	icmp6 := func(typ byte) []byte {
		icmp := make([]byte, 8)
		icmp[0] = typ
		return pkt.EthFrame(pkt.AllNodesMAC, macHost, pkt.EtherIPv6, icmpv6(addr6A, pkt.AllNodes, 255, icmp))
	}
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"ARP", pkt.GratuitousARP(macHost, addr4A), true},
		{"PPPoE discovery", pkt.EthFrame(pkt.BroadcastMAC, macHost, pkt.EtherPPPoED, make([]byte, 8)), true},
		{"IGMP", ip4(2, make([]byte, 8)), true},
		{"DHCPv4 client", udp4(68, 67), true},
		{"DHCPv4 server", udp4(67, 68), true},
		{"DHCPv6 client", udp6(546, 547), true},
		{"DHCPv6 server", udp6(547, 546), true},
		{"neighbor solicitation", pkt.NeighborQuery(macHost, addr6A, addr6B), true},
		{"neighbor advertisement", pkt.UnsolicitedNA(macHost, addr6A), true},
		{"router solicitation", icmp6(133), true},
		{"router advertisement", icmp6(134), true},
		{"redirect", icmp6(137), true},
		{"MLDv2 report", icmp6(143), true},
		{"MLD query", icmp6(130), true},
		{"echo request", icmp6(128), false},
		{"MLDv2 range edge below", icmp6(142), false},
		{"mDNS", udp4(5353, 5353), false},
		{"SSDP", udp6(1900, 1900), false},
		{"NetBIOS", udp4(137, 137), false},
		{"non-first fragment of a DHCP datagram", nonFirst, false},
		{"IPv4 ICMP echo", ip4(pkt.ProtoICMP, make([]byte, 8)), false},
		{"truncated UDP header", ip4(pkt.ProtoUDP, []byte{0, 68, 0}), false},
		{"truncated ICMPv6", pkt.EthFrame(pkt.AllNodesMAC, macHost, pkt.EtherIPv6, pkt.IPv6Packet(addr6A, pkt.AllNodes, pkt.ProtoICMPv6, nil)), false},
		{"unknown EtherType", pkt.EthFrame(pkt.BroadcastMAC, macHost, 0x88b5, make([]byte, 20)), false},
	} {
		if got := pkt.IsControl(c.frame, parse(t, c.frame)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
