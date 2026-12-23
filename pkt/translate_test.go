package pkt

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

type translation struct{ peer, own, seen string }

var translations = []translation{{"10.2.0.9", "10.2.0.2", "10.1.0.2"}, {"fd92::9", "fd92::2", "fd91::2"}}

func rawPacket(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	if src.Is4() {
		return IPv4Packet(src, dst, proto, payload)
	}
	return IPv6Packet(src, dst, proto, payload)
}

// samples builds the same packets for any own address, so a translated
// packet can be compared with one that was built for the new address.
func samples(peer, own netip.Addr, incoming bool) map[string][]byte {
	src, dst := own, peer
	if incoming {
		src, dst = peer, own
	}
	udp := UDPPacket(netip.AddrPortFrom(src, 53), netip.AddrPortFrom(dst, 4000), []byte("odd size!"))
	tcp := make([]byte, 20, 27)
	binary.BigEndian.PutUint16(tcp, 443)
	tcp[12], tcp[13] = 5<<4, flagACK
	tcp = append(tcp, "payload"...)
	echo := []byte{8, 0, 0, 0, 1, 2, 3, 4, 5, 6}
	proto := uint8(ProtoICMP)
	if src.Is6() {
		echo[0], proto = 128, ProtoICMPv6
	}
	seal := func(p uint8, b []byte, at int) []byte {
		sum := uint32(0)
		if p != ProtoICMP {
			sum = Pseudo6(src, dst, p, len(b))
		}
		clear(b[at : at+2])
		binary.BigEndian.PutUint16(b[at:], Checksum(b, sum))
		return rawPacket(src, dst, p, b)
	}
	out := map[string][]byte{"udp": udp, "tcp": seal(ProtoTCP, tcp, 16), "echo": seal(proto, echo, 2)}
	// The error answers a packet that went the other way.
	about := UDPPacket(netip.AddrPortFrom(dst, 4000), netip.AddrPortFrom(src, 53), []byte("a quoted datagram"))
	for name, quote := range map[string][]byte{"error": about, "error, truncated quote": about[:len(about)-7]} {
		body := make([]byte, 8, 8+len(quote))
		body[0], body[1] = 3, 1
		if src.Is6() {
			body[0], body[1] = 1, 0
		}
		out[name] = seal(proto, append(body, quote...), 2)
	}
	if src.Is4() {
		plain := append([]byte(nil), udp...)
		clear(plain[26:28])
		out["udp without checksum"] = plain
		return out
	}
	// A destination options header in front of the datagram.
	options := append([]byte{ProtoUDP, 0, 1, 4, 0, 0, 0, 0}, udp[40:]...)
	out["extension header"] = IPv6Packet(src, dst, 60, options)
	first := append([]byte{ProtoUDP, 0, 0, 1, 0, 0, 0, 7}, udp[40:]...)
	out["first fragment"] = IPv6Packet(src, dst, 44, first)
	out["later fragment"] = IPv6Packet(src, dst, 44, append([]byte{ProtoUDP, 0, 0, 16, 0, 0, 0, 7}, "the end of a datagram"...))
	return out
}

func TestTranslateAddr(t *testing.T) {
	for _, c := range translations {
		peer, own, seen := netip.MustParseAddr(c.peer), netip.MustParseAddr(c.own), netip.MustParseAddr(c.seen)
		for _, incoming := range []bool{false, true} {
			want := samples(peer, seen, incoming)
			for name, p := range samples(peer, own, incoming) {
				if !TranslateAddr(p, incoming, seen) || string(p) != string(want[name]) {
					t.Errorf("%s, incoming %v: % x\nwant % x", name, incoming, p, want[name])
				}
			}
		}
	}
}

// IPv4 fragments: the first one carries the transport checksum of the
// complete datagram, the others only the address.
func TestTranslateFragments(t *testing.T) {
	c := translations[0]
	build := func(own string) [][]byte {
		whole := UDPPacket(netip.AddrPortFrom(netip.MustParseAddr(own), 9), netip.AddrPortFrom(netip.MustParseAddr(c.peer), 9), make([]byte, 40))
		var out [][]byte
		for at := 20; at < len(whole); at += 24 {
			part := append(append([]byte(nil), whole[:20]...), whole[at:]...)[:20+24]
			binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
			binary.BigEndian.PutUint16(part[6:], uint16(at-20)/8|0x2000)
			clear(part[10:12])
			binary.BigEndian.PutUint16(part[10:], Checksum(part[:20], 0))
			out = append(out, part)
		}
		return out
	}
	want := build(c.seen)
	for i, p := range build(c.own) {
		if !TranslateAddr(p, false, netip.MustParseAddr(c.seen)) || string(p) != string(want[i]) {
			t.Errorf("fragment %d: % x\nwant % x", i, p, want[i])
		}
	}
}

func TestTranslateKeepsDamage(t *testing.T) {
	c := translations[1]
	p := samples(netip.MustParseAddr(c.peer), netip.MustParseAddr(c.own), false)["tcp"]
	p[len(p)-1] ^= 1
	if !TranslateAddr(p, false, netip.MustParseAddr(c.seen)) {
		t.Fatal("not translated")
	}
	if _, ok := ParseRouted(p); ok {
		t.Fatal("a damaged packet became valid")
	}
	if TranslateAddr(p, false, netip.MustParseAddr("10.0.0.1")) || TranslateAddr(p[:30], false, netip.MustParseAddr(c.own)) {
		t.Fatal("another family or a truncated header accepted")
	}
}
