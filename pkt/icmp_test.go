package pkt_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

func udp(from, to netip.Addr, n int) []byte {
	return pkt.UDPPacket(netip.AddrPortFrom(from, 4000), netip.AddrPortFrom(to, 53), make([]byte, n))
}

func TestUnreachableIPv4(t *testing.T) {
	orig := udp(addr4A, addr4B, 100)
	reply := pkt.Unreachable(orig)
	h, ok := pkt.ParseIP(reply)
	if !ok || h.Proto != pkt.ProtoICMP || h.Src != addr4B || h.Dst != addr4A {
		t.Fatalf("reply header %+v, %v: want ICMP from the original destination to its source", h, ok)
	}
	icmp := reply[20:]
	if icmp[0] != 3 || icmp[1] != 0 {
		t.Errorf("type %d code %d, want destination network unreachable (3/0)", icmp[0], icmp[1])
	}
	if pkt.Checksum(icmp, 0) != 0 || pkt.Checksum(reply[:20], 0) != 0 {
		t.Error("reply checksums are invalid")
	}
	if got := string(icmp[8:]); got != string(orig[:28]) {
		t.Errorf("quote is %d bytes, want the original IP header and 8 bytes", len(icmp)-8)
	}
	if len(pkt.Unreachable(udp(addr4A, addr4B, 0))) != 20+8+28 {
		t.Error("a packet with an 8 byte transport header is quoted completely")
	}
}

func TestUnreachableIPv6(t *testing.T) {
	orig := udp(addr6A, addr6B, 100)
	reply := pkt.Unreachable(orig)
	h, ok := pkt.ParseIP(reply)
	if !ok || h.Proto != pkt.ProtoICMPv6 || h.Src != addr6B || h.Dst != addr6A {
		t.Fatalf("reply header %+v, %v: want ICMPv6 from the original destination to its source", h, ok)
	}
	icmp := reply[40:]
	if icmp[0] != 1 || icmp[1] != 0 {
		t.Errorf("type %d code %d, want no route to destination (1/0)", icmp[0], icmp[1])
	}
	if pkt.Checksum(icmp, pkt.Pseudo6(h.Src, h.Dst, pkt.ProtoICMPv6, len(icmp))) != 0 {
		t.Error("reply checksum is invalid")
	}
	if string(icmp[8:]) != string(orig) {
		t.Error("a small packet is quoted completely")
	}
	if got := len(pkt.Unreachable(udp(addr6A, addr6B, 3000))); got != 1280 {
		t.Errorf("reply to a large packet is %d bytes, want the IPv6 minimum MTU 1280", got)
	}
}

func TestUnreachableRefusals(t *testing.T) {
	icmp4 := func(typ byte, n int) []byte {
		m := make([]byte, n)
		if n > 0 {
			m[0] = typ
		}
		return pkt.IPv4Packet(addr4A, addr4B, pkt.ProtoICMP, m)
	}
	icmp6 := func(typ byte) []byte {
		m := make([]byte, 8)
		m[0] = typ
		return pkt.IPv6Packet(addr6A, addr6B, pkt.ProtoICMPv6, m)
	}
	frag := udp(addr4A, addr4B, 20)
	frag[6], frag[7] = 0, 1 // non-first fragment
	for _, c := range []struct {
		name string
		in   []byte
		want bool // an error is sent
	}{
		{"IPv4 echo request", icmp4(8, 8), true},
		{"IPv4 ICMP error", icmp4(3, 8), false},
		{"IPv4 time exceeded", icmp4(11, 8), false},
		{"IPv4 ICMP without a message", icmp4(0, 0), false},
		{"IPv4 non-first fragment", frag, false},
		{"IPv4 link-local source", udp(netip.MustParseAddr("169.254.1.1"), addr4B, 8), false},
		{"IPv4 multicast destination", udp(addr4A, netip.MustParseAddr("224.0.0.251"), 8), false},
		{"IPv4 unspecified source", udp(netip.IPv4Unspecified(), addr4B, 8), false},
		{"IPv6 echo request", icmp6(128), true},
		{"IPv6 destination unreachable", icmp6(1), false},
		{"IPv6 packet too big", icmp6(2), false},
		{"IPv6 neighbor solicitation", icmp6(135), false},
		{"IPv6 router advertisement", icmp6(134), false},
		{"IPv6 truncated ICMPv6", pkt.IPv6Packet(addr6A, addr6B, pkt.ProtoICMPv6, nil), false},
		{"IPv6 link-local source", udp(netip.MustParseAddr("fe80::1"), addr6B, 8), false},
		{"IPv6 multicast destination", udp(addr6A, pkt.AllNodes, 8), false},
		{"empty", nil, false},
		{"not IP", []byte{0x10, 0, 0}, false},
	} {
		if got := pkt.Unreachable(c.in) != nil; got != c.want {
			t.Errorf("%s: error sent = %v, want %v", c.name, got, c.want)
		}
	}
}

func ExampleUnreachable() {
	packet := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.10:4000"), netip.MustParseAddrPort("198.51.100.20:53"), []byte("query"))
	reply := pkt.Unreachable(packet)
	h, _ := pkt.ParseIP(reply)
	fmt.Printf("ICMP type %d from %s to %s\n", reply[20], h.Src, h.Dst)
	// Output: ICMP type 3 from 198.51.100.20 to 192.0.2.10
}

func TestUnsolicitedNA(t *testing.T) {
	for _, a := range []netip.Addr{addr6A, netip.MustParseAddr("fe80::2")} {
		frame := pkt.UnsolicitedNA(macHost, a)
		f := parse(t, frame)
		if f.Dst != pkt.AllNodesMAC || f.Src != macHost || f.EtherType != pkt.EtherIPv6 || f.IP != 6 {
			t.Fatalf("frame %+v, want IPv6 from the host to the all-nodes MAC", f)
		}
		ip := frame[f.L3Off:]
		h, ok := pkt.ParseIP(ip)
		if !ok || h.Src != a || h.Dst != pkt.AllNodes || ip[7] != 255 {
			t.Fatalf("header %+v, hop limit %d: want from %s to ff02::1 with hop limit 255", h, ip[7], a)
		}
		icmp := ip[40:]
		if icmp[0] != 136 || icmp[4] != 0x20 {
			t.Errorf("type %d flags %#x, want an advertisement with only override set", icmp[0], icmp[4])
		}
		n, ok := pkt.ParseNeighbor(frame)
		if !ok || !n.Reply || n.Sender != a || n.Target != a || n.Source != macHost {
			t.Errorf("parsed %+v, %v: want an advertisement of %s from the host MAC", n, ok, a)
		}
	}
}

func ExampleUnsolicitedNA() {
	frame := pkt.UnsolicitedNA(pkt.MAC{0x02, 0, 0, 0, 0, 1}, netip.MustParseAddr("2001:db8::1"))
	n, ok := pkt.ParseNeighbor(frame)
	fmt.Println(ok, n.Reply, n.Target)
	// Output: true true 2001:db8::1
}
