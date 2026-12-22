package pkt_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

func udp(from, to netip.Addr, n int) []byte {
	return pkt.UDPPacket(netip.AddrPortFrom(from, 4000), netip.AddrPortFrom(to, 53), make([]byte, n))
}

func TestUnreachable(t *testing.T) {
	for _, tc := range []struct {
		reason pkt.UnreachableReason
		v4, v6 byte
	}{
		{pkt.HostUnreachable, 1, 3},
		{pkt.NetworkUnreachable, 0, 0},
		{pkt.PortUnreachable, 3, 4},
		{pkt.AdministrativelyProhibited, 13, 1},
	} {
		for _, n := range []int{0, 101, 3000} {
			for _, fam := range []struct {
				a, b          netip.Addr
				offset, limit int
				typ, code     byte
			}{
				{addr4A, addr4B, 20, 576, 3, tc.v4},
				{addr6A, addr6B, 40, 1280, 1, tc.v6},
			} {
				orig := udp(fam.a, fam.b, n)
				padded := append(bytes.Clone(orig), 1, 2, 3)
				reply := pkt.Unreachable(padded, tc.reason)
				h, ok := pkt.ParseIP(reply)
				r, valid := pkt.ParseRouted(reply)
				if !ok || !valid || h.Src != fam.b || h.Dst != fam.a || reply[fam.offset] != fam.typ || reply[fam.offset+1] != fam.code ||
					!bytes.Equal(r.Quote, orig[:min(len(orig), fam.limit-fam.offset-8)]) || !bytes.Equal(orig, padded[:len(orig)]) {
					t.Errorf("reason %d, source %s, payload %d: invalid reply %x", tc.reason, fam.a, n, reply)
				}
			}
		}
	}
	if pkt.Unreachable(udp(addr4A, addr4B, 0), 255) != nil {
		t.Fatal("unknown reason accepted")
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
		{"IPv4 broadcast", udp(addr4A, netip.MustParseAddr("255.255.255.255"), 0), false},
		{"IPv6 unspecified source", udp(netip.IPv6Unspecified(), addr6B, 0), false},
		{"IPv6 non-first fragment", pkt.IPv6Packet(addr6A, addr6B, 44, []byte{17, 0, 0, 8, 0, 0, 0, 0}), false},
		{"IPv6 ICMP after options", pkt.IPv6Packet(addr6A, addr6B, 60, []byte{58, 0, 0, 0, 0, 0, 0, 0, 1}), false},
		{"IPv4 ICMP error", icmp4(3, 8), false},
		{"IPv4 source quench", icmp4(4, 8), false},
		{"IPv4 redirect", icmp4(5, 8), false},
		{"IPv4 parameter problem", icmp4(12, 8), false},
		{"IPv6 ICMP after authentication", pkt.IPv6Packet(addr6A, addr6B, 51, []byte{58, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}), false},
		{"IPv6 nested fragment headers", pkt.IPv6Packet(addr6A, addr6B, 44, []byte{44, 0, 0, 8, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0}), false},
		{"IPv4 time exceeded", icmp4(11, 8), false},
		{"IPv4 ICMP without a message", icmp4(0, 0), false},
		{"IPv4 non-first fragment", frag, false},
		{"IPv4 link-local source", udp(netip.MustParseAddr("169.254.1.1"), addr4B, 8), true},
		{"IPv4 multicast destination", udp(addr4A, netip.MustParseAddr("224.0.0.251"), 8), false},
		{"IPv4 unspecified source", udp(netip.IPv4Unspecified(), addr4B, 8), false},
		{"IPv6 echo request", icmp6(128), true},
		{"IPv6 destination unreachable", icmp6(1), false},
		{"IPv6 packet too big", icmp6(2), false},
		{"IPv6 neighbor solicitation", icmp6(135), false},
		{"IPv6 router advertisement", icmp6(134), false},
		{"IPv6 truncated ICMPv6", pkt.IPv6Packet(addr6A, addr6B, pkt.ProtoICMPv6, nil), false},
		{"IPv6 link-local source", udp(netip.MustParseAddr("fe80::1"), addr6B, 8), true},
		{"IPv6 multicast destination", udp(addr6A, pkt.AllNodes, 8), false},
		{"empty", nil, false},
		{"not IP", []byte{0x10, 0, 0}, false},
	} {
		if got := pkt.Unreachable(c.in, pkt.HostUnreachable) != nil; got != c.want {
			t.Errorf("%s: error sent = %v, want %v", c.name, got, c.want)
		}
	}
}

func ExampleUnreachable() {
	packet := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.10:4000"), netip.MustParseAddrPort("198.51.100.20:53"), []byte("query"))
	reply := pkt.Unreachable(packet, pkt.NetworkUnreachable)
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

// tcpSeg builds a TCP segment from a:1000 to b:80 with flags, sequence
// and acknowledgment numbers and n payload bytes.
func tcpSeg(a, b netip.Addr, flags byte, seq, ack uint32, n int) []byte {
	seg := make([]byte, 20+n)
	binary.BigEndian.PutUint16(seg[0:], 1000)
	binary.BigEndian.PutUint16(seg[2:], 80)
	binary.BigEndian.PutUint32(seg[4:], seq)
	binary.BigEndian.PutUint32(seg[8:], ack)
	seg[12], seg[13] = 5<<4, flags
	if a.Is4() {
		return pkt.IPv4Packet(a, b, pkt.ProtoTCP, seg)
	}
	return pkt.IPv6Packet(a, b, pkt.ProtoTCP, seg)
}

func TestReset(t *testing.T) {
	const syn, ack, psh, rst = 0x02, 0x10, 0x08, 0x04
	for _, fam := range [][2]netip.Addr{{addr4A, addr4B}, {addr6A, addr6B}} {
		a, b := fam[0], fam[1]
		for _, c := range []struct {
			flags            byte
			n                int
			seq, ack, flags2 uint32
		}{
			{syn, 0, 0, 101, rst | ack},  // SYN: acknowledge seq+1
			{psh | ack, 10, 500, 0, rst}, // ACK set: seq = their ack
			{psh, 10, 0, 110, rst | ack}, // no ACK: acknowledge the data
		} {
			reply := pkt.Reset(tcpSeg(a, b, c.flags, 100, 500, c.n))
			h, ok := pkt.ParseIP(reply)
			if !ok || h.Proto != pkt.ProtoTCP || h.Src != b || h.Dst != a {
				t.Fatalf("reply header %+v, %v", h, ok)
			}
			off := 20
			var sum uint32
			if a.Is6() {
				off = 40
				sum = pkt.Pseudo6(b, a, pkt.ProtoTCP, 20)
			} else {
				s, d := b.As4(), a.As4()
				sum = uint32(binary.BigEndian.Uint16(s[:2])) + uint32(binary.BigEndian.Uint16(s[2:])) +
					uint32(binary.BigEndian.Uint16(d[:2])) + uint32(binary.BigEndian.Uint16(d[2:])) + pkt.ProtoTCP + 20
			}
			seg := reply[off:]
			if pkt.Checksum(seg, sum) != 0 {
				t.Error("RST checksum is invalid")
			}
			if binary.BigEndian.Uint16(seg) != 80 || binary.BigEndian.Uint16(seg[2:]) != 1000 {
				t.Error("RST ports are not swapped")
			}
			if got := [3]uint32{binary.BigEndian.Uint32(seg[4:]), binary.BigEndian.Uint32(seg[8:]), uint32(seg[13])}; got != [3]uint32{c.seq, c.ack, c.flags2} {
				t.Errorf("flags %#x: seq/ack/flags %v, want %v", c.flags, got, [3]uint32{c.seq, c.ack, c.flags2})
			}
		}
		if pkt.Reset(tcpSeg(a, b, rst, 1, 0, 0)) != nil {
			t.Error("a RST is answered")
		}
		if pkt.Reset(udp(a, b, 8)) != nil {
			t.Error("UDP is answered with a RST")
		}
	}
}

func TestReject(t *testing.T) {
	if r := pkt.Reject(tcpSeg(addr4A, addr4B, 0x02, 1, 0, 0)); len(r) != 40 || r[9] != pkt.ProtoTCP {
		t.Errorf("TCP SYN: reply %x, want a RST", r)
	}
	if r := pkt.Reject(tcpSeg(addr6A, addr6B, 0x04, 1, 0, 0)); r != nil {
		t.Errorf("TCP RST: reply %x, want none", r)
	}
	if r := pkt.Reject(udp(addr6A, addr6B, 8)); len(r) < 42 || r[40] != 1 || r[41] != 1 {
		t.Errorf("UDP: reply %x, want administratively prohibited", r)
	}
}

func ExampleReject() {
	packet := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.10:4000"), netip.MustParseAddrPort("198.51.100.20:53"), []byte("query"))
	reply := pkt.Reject(packet)
	fmt.Printf("ICMP type %d code %d\n", reply[20], reply[21])
	// Output: ICMP type 3 code 13
}

func TestResetEdges(t *testing.T) {
	// Options: the data offset is 6 words, 4 bytes of payload follow.
	opt := tcpSeg(addr4A, addr4B, 0x02, 100, 0, 8)
	opt[20+12] = 6 << 4
	opt[2], opt[3] = 0, 48 // IP total length: 4 bytes of trailing padding
	opt = append(opt, 0, 0, 0, 0)
	if r := pkt.Reset(opt); len(r) != 40 || binary.BigEndian.Uint32(r[28:]) != 100+4+1 {
		t.Errorf("options and padding: reply %x, want ack 105", r)
	}
	// IPv6 hop-by-hop header before TCP.
	seg := tcpSeg(addr6A, addr6B, 0x02, 7, 0, 0)[40:]
	hbh := append([]byte{pkt.ProtoTCP, 0, 1, 4, 0, 0, 0, 0}, seg...)
	if r := pkt.Reset(pkt.IPv6Packet(addr6A, addr6B, 0, hbh)); len(r) != 60 || binary.BigEndian.Uint32(r[48:]) != 8 {
		t.Errorf("hop-by-hop: reply %x, want a RST acknowledging 8", r)
	}
	// First fragments: no ACK, the length is unknown.
	mf := tcpSeg(addr4A, addr4B, 0x02, 1, 0, 0)
	mf[6] |= 0x20
	fh := append([]byte{pkt.ProtoTCP, 0, 0, 1, 0, 0, 0, 1}, seg...)
	for name, p := range map[string][]byte{
		"IPv4 first fragment": mf,
		"IPv6 first fragment": pkt.IPv6Packet(addr6A, addr6B, 44, fh),
		"truncated header":    tcpSeg(addr4A, addr4B, 0x02, 1, 0, 0)[:30],
		"bad data offset":     func() []byte { p := tcpSeg(addr4A, addr4B, 0x02, 1, 0, 0); p[32] = 4 << 4; return p }(),
	} {
		if r := pkt.Reject(p); r != nil {
			t.Errorf("%s: reply %x, want none", name, r)
		}
	}
}

func TestLinkLocalICMP(t *testing.T) {
	for _, tc := range []struct{ src, dst, group string }{
		{"169.254.1.1", "169.254.1.2", "224.0.0.1"},
		{"fe80::1", "fe80::2", "ff02::1"},
	} {
		src, dst := netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst)
		for _, to := range []netip.Addr{dst, netip.MustParseAddr(tc.group)} {
			p := udp(src, to, 1500)
			if src.Is4() {
				setFragQuoteHeader(p)
			}
			for _, reply := range [][]byte{pkt.TooBig(p, 1280), pkt.Unreachable(p, pkt.HostUnreachable)} {
				if to.IsMulticast() {
					if reply != nil {
						t.Errorf("multicast %s answered", to)
					}
					continue
				}
				h, ok := pkt.ParseIP(reply)
				if !ok || h.Src != dst || h.Dst != src {
					t.Errorf("missing reply to %s", src)
					continue
				}
				mustRouted(t, reply)
			}
		}
	}
}
