package pkt_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

// tcpPacket builds an IP packet carrying a TCP segment (flags set, 20-byte
// header) with a correct checksum.
func tcpPacket(src, dst netip.AddrPort, flags byte, payload []byte) []byte {
	tcp := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	tcp[12], tcp[13] = 5<<4, flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	tcp = append(tcp, payload...)
	if src.Addr().Is6() {
		binary.BigEndian.PutUint16(tcp[16:], pkt.Checksum(tcp, pkt.Pseudo6(src.Addr(), dst.Addr(), pkt.ProtoTCP, len(tcp))))
		return pkt.IPv6Packet(src.Addr(), dst.Addr(), pkt.ProtoTCP, tcp)
	}
	a, b := src.Addr().As4(), dst.Addr().As4()
	sum := uint32(binary.BigEndian.Uint16(a[0:])) + uint32(binary.BigEndian.Uint16(a[2:])) +
		uint32(binary.BigEndian.Uint16(b[0:])) + uint32(binary.BigEndian.Uint16(b[2:])) + uint32(pkt.ProtoTCP) + uint32(len(tcp))
	binary.BigEndian.PutUint16(tcp[16:], pkt.Checksum(tcp, sum))
	return pkt.IPv4Packet(src.Addr(), dst.Addr(), pkt.ProtoTCP, tcp)
}

func TestRewriteTCP(t *testing.T) {
	for _, c := range []struct {
		name           string
		from, to       netip.AddrPort
		newSrc, newDst netip.AddrPort
	}{
		{"IPv4", ap(addr4A, 40000), ap(addr4B, 443), netip.MustParseAddrPort("10.0.0.7:1025"), netip.MustParseAddrPort("203.0.113.9:8443")},
		{"IPv6", ap(addr6A, 40000), ap(addr6B, 443), netip.MustParseAddrPort("[fd00::7]:1025"), netip.MustParseAddrPort("[2001:db8::99]:8443")},
		{"ports only", ap(addr4A, 40000), ap(addr4B, 443), ap(addr4A, 1), ap(addr4B, 65535)},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := tcpPacket(c.from, c.to, 0x18, []byte("odd payload!"))
			r := mustRouted(t, b)
			if !pkt.RewriteTCP(b, r, c.newSrc, c.newDst) {
				t.Fatal("rewrite failed")
			}
			after := mustRouted(t, b) // both checksums are still valid
			if after.Flow.Src != c.newSrc || after.Flow.Dst != c.newDst {
				t.Fatalf("flow = %v -> %v, want %v -> %v", after.Flow.Src, after.Flow.Dst, c.newSrc, c.newDst)
			}
			if got := string(b[len(b)-12:]); got != "odd payload!" {
				t.Fatalf("payload changed to %q", got)
			}
			// Rewriting back restores the original packet bit for bit.
			if !pkt.RewriteTCP(b, after, c.from, c.to) {
				t.Fatal("rewrite back failed")
			}
			want := tcpPacket(c.from, c.to, 0x18, []byte("odd payload!"))
			if string(b) != string(want) {
				t.Fatalf("round trip differs:\n got %x\nwant %x", b, want)
			}
		})
	}
}

func TestRewriteTCPRejects(t *testing.T) {
	from, to := ap(addr4A, 40000), ap(addr4B, 443)
	newSrc, newDst := ap(netip.MustParseAddr("10.0.0.7"), 1025), ap(netip.MustParseAddr("203.0.113.9"), 8443)
	tcp := tcpPacket(from, to, 0x02, nil)
	r := mustRouted(t, tcp)
	udp := pkt.UDPPacket(from, to, []byte("x"))
	quoteRouted := mustRouted(t, icmpErrorAbout(netip.MustParseAddr("203.0.113.1"), tcpPacket(from, to, 0x10, []byte("0123456789"))))
	for _, c := range []struct {
		name     string
		b        []byte
		r        pkt.Routed
		src, dst netip.AddrPort
	}{
		{"UDP packet", udp, mustRouted(t, udp), newSrc, newDst},
		{"ICMP error quote", tcp, quoteRouted, newSrc, newDst},
		{"invalid source", tcp, r, netip.AddrPort{}, newDst},
		{"invalid destination", tcp, r, newSrc, netip.AddrPort{}},
		{"source family changes", tcp, r, ap(addr6A, 1), newDst},
		{"destination family changes", tcp, r, newSrc, ap(addr6B, 1)},
		{"truncated header", tcp[:30], r, newSrc, newDst},
		{"truncated address", tcp[:10], r, newSrc, newDst},
		{"empty", nil, r, newSrc, newDst},
	} {
		if pkt.RewriteTCP(append([]byte(nil), c.b...), c.r, c.src, c.dst) {
			t.Errorf("%s: accepted", c.name)
		}
	}
}
