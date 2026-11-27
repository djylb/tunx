package pkt

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
)

var (
	macA   = MAC{0xfe, 0, 0, 0, 0, 0xa}
	macB   = MAC{0xfe, 0, 0, 0, 0, 0xb}
	macLAN = MAC{0x02, 0, 0, 0, 0, 0x1}
)

func tcpSYN(v6 bool, tags int, pppoe bool, mss uint16, flags byte) []byte {
	ip := testSYNPacket(v6, mss, flags)
	return tagged(macA, macB, tags, pppoe, v6, ip)
}

func TestPartialChecksum(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		b := tcpSYN(v6, 0, false, 1400, 0x02)
		expected := bytes.Clone(b)
		f, _ := ParseFrame(b)
		ip, h, ok := EthernetIP(b, f)
		if !ok {
			t.Fatal("invalid test frame")
		}
		tcp := ip[l4Offset(ip):]
		seed := ^Checksum(nil, Pseudo6(h.Src, h.Dst, h.Proto, len(tcp)))
		binary.BigEndian.PutUint16(tcp[16:], seed^1)
		if FinishPartialChecksum(b) {
			t.Fatal("accepted mismatched pseudo-header seed")
		}
		binary.BigEndian.PutUint16(tcp[16:], seed)
		if !FinishPartialChecksum(b) || !bytes.Equal(b, expected) {
			t.Fatalf("partial checksum completion changed the packet (IPv6 %t)", v6)
		}
	}
}

func mssOf(t *testing.T, b []byte) uint16 {
	t.Helper()
	f, _ := ParseFrame(b)
	tr := Transport(b, f)
	tcp := b[tr.Off:]
	var sum uint32
	ip := b[f.L3Off:]
	if f.IP == 4 {
		sum = testPseudo4(netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20])), ProtoTCP, len(tcp))
	} else {
		sum = Pseudo6(netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40])), ProtoTCP, len(tcp))
	}
	if Checksum(tcp, sum) != 0 {
		t.Fatal("TCP checksum broken")
	}
	return binary.BigEndian.Uint16(tcp[22:24])
}

// SYN and SYN-ACK are clamped to the datagram payload
// minus Ethernet, tags, PPPoE, IP and TCP headers; the checksum stays
// valid; other segments and smaller MSS values are untouched.
func TestClampMSS(t *testing.T) {
	const payload = 1400
	for _, c := range []struct {
		name  string
		tags  int
		want  uint16
		v6    bool
		pppoe bool
	}{
		{"v4", 0, payload - 14 - 20 - 20, false, false},
		{"v4 vlan", 1, payload - 18 - 20 - 20, false, false},
		{"v4 qinq", 2, payload - 22 - 20 - 20, false, false},
		{"v4 pppoe", 0, payload - 22 - 20 - 20, false, true},
		{"v6", 0, payload - 14 - 40 - 20, true, false},
		{"v6 vlan pppoe", 1, payload - 26 - 40 - 20, true, true},
	} {
		for _, fl := range []byte{0x02, 0x12} {
			b := tcpSYN(c.v6, c.tags, c.pppoe, 1460, fl)
			f, _ := ParseFrame(b)
			if !ClampMSS(b, f, payload) || mssOf(t, b) != c.want {
				t.Errorf("%s flags %#x: mss %d, want %d", c.name, fl, mssOf(t, b), c.want)
			}
		}
	}
	b := tcpSYN(false, 0, false, 1460, 0x10) // ACK only
	f, _ := ParseFrame(b)
	if ClampMSS(b, f, payload) || mssOf(t, b) != 1460 {
		t.Error("non-SYN clamped")
	}
	b = tcpSYN(false, 0, false, 1200, 0x02)
	f, _ = ParseFrame(b)
	if ClampMSS(b, f, payload) || mssOf(t, b) != 1200 {
		t.Error("smaller MSS raised")
	}
	if ClampMSS(b, f, 0) {
		t.Error("clamped without datagrams")
	}
}

func udpFrame(src MAC, sport, dport uint16, v6 bool) []byte {
	if v6 {
		u := make([]byte, 12)
		binary.BigEndian.PutUint16(u[0:2], sport)
		binary.BigEndian.PutUint16(u[2:4], dport)
		return EthFrame(AllNodesMAC, src, EtherIPv6, IPv6Packet(netip.MustParseAddr("fe80::1"), AllNodes, ProtoUDP, u))
	}
	return UDP4Frame(BroadcastMAC, src, netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("255.255.255.255"), sport, dport, []byte("x"))
}

func icmp6Frame(src MAC, typ byte, opt []byte) []byte {
	n := 24
	if typ == 133 {
		n = 8
	}
	body := append(make([]byte, n), opt...)
	body[0] = typ
	return EthFrame(AllNodesMAC, src, EtherIPv6, IPv6Packet(netip.MustParseAddr("fe80::1"), AllNodes, ProtoICMPv6, body))
}

// Check filtering of untrusted ingress frames.
func TestGuard(t *testing.T) {
	lla := func(typ byte, m MAC) []byte { return append([]byte{typ, 1}, m[:]...) }
	icmp4 := func(typ byte) []byte {
		return EthFrame(BroadcastMAC, macA, EtherIPv4, IPv4Packet(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), ProtoICMP, []byte{typ, 0, 0, 0, 0, 0, 0, 0}))
	}
	pppoeD := func(code byte) []byte {
		return EthFrame(BroadcastMAC, macA, EtherPPPoED, []byte{0x11, code, 0, 0, 0, 0})
	}
	for _, c := range []struct {
		name string
		b    []byte
		drop bool
	}{
		{"dhcp server", udpFrame(macA, 67, 68, false), true},
		{"dhcp client", udpFrame(macA, 68, 67, false), false},
		{"dhcpv6 server", udpFrame(macA, 547, 546, true), true},
		{"dhcpv6 client", udpFrame(macA, 546, 547, true), false},
		{"ra", icmp6Frame(macA, 134, nil), true},
		{"redirect6", icmp6Frame(macA, 137, nil), true},
		{"redirect4", icmp4(5), true},
		{"echo4", icmp4(8), false},
		{"pado", pppoeD(0x07), true},
		{"pads", pppoeD(0x65), true},
		{"padi", pppoeD(0x09), false},
		{"arp own", GratuitousARP(macA, netip.MustParseAddr("10.0.0.5")), false},
		{"arp spoofed", EthFrame(BroadcastMAC, macA, EtherARP, ARPPacket(1, macB, netip.MustParseAddr("10.0.0.5"), MAC{}, netip.MustParseAddr("10.0.0.1"))), true},
		{"ns own", icmp6Frame(macA, 135, lla(1, macA)), false},
		{"ns spoofed", icmp6Frame(macA, 135, lla(1, macB)), true},
		{"na spoofed", icmp6Frame(macA, 136, lla(2, macB)), true},
		{"rs own", icmp6Frame(macA, 133, lla(1, macA)), false},
		{"rs spoofed", icmp6Frame(macA, 133, lla(1, macB)), true},
		{"vlan dhcp server", tagged(BroadcastMAC, macA, 2, false, false, udpFrame(macA, 67, 68, false)[EthHeader:]), true},
	} {
		f, ok := ParseFrame(c.b)
		if !ok || GuardDrop(c.b, f) != c.drop {
			t.Errorf("%s: drop %v, want %v", c.name, !c.drop, c.drop)
		}
	}
}

func TestNeighborAnswer(t *testing.T) {
	self := macLAN
	owned := netip.MustParseAddr("192.168.1.130")
	owns := func(a netip.Addr) bool { return a == owned || a == netip.MustParseAddr("fd00::130") }
	req := EthFrame(BroadcastMAC, macB, EtherARP, ARPPacket(1, macB, netip.MustParseAddr("192.168.1.2"), MAC{}, owned))
	r := NeighborAnswer(req, self, owns)
	want := EthFrame(macB, self, EtherARP, ARPPacket(2, self, owned, macB, netip.MustParseAddr("192.168.1.2")))
	if !bytes.Equal(r, want) {
		t.Fatalf("arp reply %x", r)
	}
	if NeighborAnswer(EthFrame(BroadcastMAC, macB, EtherARP, ARPPacket(1, macB, netip.MustParseAddr("192.168.1.2"), MAC{}, netip.MustParseAddr("192.168.1.3"))), self, owns) != nil {
		t.Fatal("answered for a foreign address")
	}
	if NeighborAnswer(GratuitousARP(macB, owned), self, owns) != nil {
		t.Fatal("answered a gratuitous ARP")
	}
	src := netip.MustParseAddr("fd00::2")
	nsF := NeighborQuery(macB, src, netip.MustParseAddr("fd00::130"))
	bad := bytes.Clone(nsF)
	bad[len(bad)-1] ^= 1
	if NeighborAnswer(bad, self, owns) != nil {
		t.Fatal("answered corrupt NS")
	}
	na := NeighborAnswer(nsF, self, owns)
	if na == nil || !bytes.Equal(na[0:6], macB[:]) {
		t.Fatal("no NA")
	}
	f, _ := ParseFrame(na)
	tr := Transport(na, f)
	if na[tr.Off] != 136 || na[tr.Off+4] != 0x40 || !bytes.Equal(na[tr.Off+26:tr.Off+32], self[:]) ||
		Checksum(na[tr.Off:], Pseudo6(netip.MustParseAddr("fd00::130"), src, ProtoICMPv6, len(na)-tr.Off)) != 0 {
		t.Fatalf("bad NA %x", na)
	}
}

func udp4(src, dst string, dport uint16, n int, df bool) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	u := make([]byte, 8+n)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	b := IPv4Packet(s, d, ProtoUDP, u)
	if df {
		b[6] |= 0x40
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:12], Checksum(b[:20], 0))
	}
	return b
}

func udp6(src, dst string, dport uint16, n int) []byte {
	u := make([]byte, 8+n)
	binary.BigEndian.PutUint16(u[2:4], dport)
	return IPv6Packet(netip.MustParseAddr(src), netip.MustParseAddr(dst), ProtoUDP, u)
}

func TestParseIP(t *testing.T) {
	h, ok := ParseIP(udp4("10.8.0.2", "10.99.0.1", 53, 4, true))
	if !ok || h.Src.String() != "10.8.0.2" || h.Dst.String() != "10.99.0.1" || h.Proto != ProtoUDP || h.DstPort != 53 || !h.DF {
		t.Fatalf("v4 %+v", h)
	}
	h, ok = ParseIP(udp6("fd00::2", "fd99::1", 443, 0))
	if !ok || h.Dst.String() != "fd99::1" || h.DstPort != 443 {
		t.Fatalf("v6 %+v", h)
	}
	if _, ok := ParseIP([]byte{0x45, 0}); ok {
		t.Fatal("truncated accepted")
	}
}

// Above the mtu with DF (IPv4) or always (IPv6) the
// sender gets ICMP fragmentation needed / Packet Too Big with the mtu.
func TestTooBig(t *testing.T) {
	p := udp4("10.8.0.2", "10.99.0.1", 53, 1500, true)
	r := TooBig(p, 1400)
	h, ok := ParseIP(r)
	if !ok || h.Proto != ProtoICMP || h.Src.String() != "10.99.0.1" || h.Dst.String() != "10.8.0.2" {
		t.Fatalf("reply %+v", h)
	}
	icmp := r[20:]
	if icmp[0] != 3 || icmp[1] != 4 || binary.BigEndian.Uint16(icmp[6:8]) != 1400 || Checksum(icmp, 0) != 0 || Checksum(r[:20], 0) != 0 {
		t.Fatalf("icmp % x", icmp[:8])
	}
	if TooBig(udp4("10.8.0.2", "10.99.0.1", 53, 1500, false), 1400) != nil {
		t.Fatal("ICMP for a packet without DF")
	}
	p6 := udp6("fd00::2", "fd99::1", 53, 1500)
	r6 := TooBig(p6, 1280)
	h6, _ := ParseIP(r6)
	if h6.Proto != ProtoICMPv6 || r6[40] != 2 || binary.BigEndian.Uint32(r6[44:48]) != 1280 || len(r6) > 1280 {
		t.Fatalf("v6 reply % x", r6[:48])
	}
	if Checksum(r6[40:], Pseudo6(h6.Src, h6.Dst, ProtoICMPv6, len(r6)-40)) != 0 {
		t.Fatal("ICMPv6 checksum")
	}
	if TooBig(r6, 1280) != nil {
		t.Fatal("ICMPv6 error answered")
	}
}

func TestRewriteAddr(t *testing.T) {
	for _, c := range []struct{ src, dst, to string }{{"10.0.0.1:5", "198.18.0.9:7", "10.99.0.1"}, {"[fd00::1]:5", "[fd00::9]:7", "fd99::1"}} {
		p := UDPPacket(netip.MustParseAddrPort(c.src), netip.MustParseAddrPort(c.dst), []byte("payload!"))
		if !RewriteAddr(p, true, netip.MustParseAddr(c.to)) {
			t.Fatal("not rewritten")
		}
		src, dst, payload, ok := UDPPayload(p)
		want := UDPPacket(src, netip.AddrPortFrom(netip.MustParseAddr(c.to), dst.Port()), payload)
		if !ok || string(p) != string(want) {
			t.Fatalf("%s: % x\nwant % x", c.to, p, want)
		}
	}
}

// TestClampMSSIP: an IP packet without a link header (ip mode) is clamped
// to payload minus the IP and TCP headers, the checksum kept valid;
// anything not IP is left alone.
func TestClampMSSIP(t *testing.T) {
	const payload = 1400
	for _, v6 := range []bool{false, true} {
		fr := tcpSYN(v6, 0, false, 1460, 0x02)
		ip := fr[EthHeader:]
		want := uint16(payload - 20 - 20)
		if v6 {
			want = payload - 40 - 20
		}
		if !ClampMSSIP(ip, payload) || mssOf(t, fr) != want {
			t.Errorf("v6 %v: mss %d, want %d", v6, mssOf(t, fr), want)
		}
	}
	if ClampMSSIP(nil, payload) || ClampMSSIP([]byte{0x50, 0, 0, 0}, payload) {
		t.Error("clamped a non-IP packet")
	}
}

// Fixed IPv4 SYN with MSS 1460 and the expected checksum after clamping to 1360.
func TestClampMSSFixedBytes(t *testing.T) {
	const before = "4500002c00000000400666ca0a0000010a0000029c400050000000000000000060020000e7930000020405b4"
	const after = "4500002c00000000400666ca0a0000010a0000029c400050000000000000000060020000e7f7000002040550"
	b, err := hex.DecodeString(before)
	if err != nil {
		t.Fatal(err)
	}
	if !ClampMSSIP(b, 1400) || hex.EncodeToString(b) != after {
		t.Fatalf("clamped to %x, want %s", b, after)
	}
}
