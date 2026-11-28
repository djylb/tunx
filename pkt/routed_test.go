package pkt_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

// icmpErrorAbout wraps quote in a destination-unreachable error from router to
// the quote's source.
func icmpErrorAbout(router netip.Addr, quote []byte) []byte {
	h, _ := pkt.ParseIP(quote)
	if h.Src.Is4() {
		msg := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quote...)
		c := pkt.Checksum(msg, 0)
		msg[2], msg[3] = byte(c>>8), byte(c)
		return pkt.IPv4Packet(router, h.Src, pkt.ProtoICMP, msg)
	}
	msg := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quote...)
	return icmpv6(router, h.Src, 64, msg)
}

func mustRouted(t *testing.T, b []byte) pkt.Routed {
	t.Helper()
	r, ok := pkt.ParseRouted(b)
	if !ok {
		t.Fatalf("packet %x is not routable", b)
	}
	return r
}

func TestRewriteRoutedPlain(t *testing.T) {
	for _, c := range []struct{ from, to, outer netip.Addr }{
		{addr4A, addr4B, netip.MustParseAddr("203.0.113.5")},
		{addr6A, addr6B, netip.MustParseAddr("2001:db8::99")},
	} {
		for _, dst := range []bool{false, true} {
			b := pkt.UDPPacket(ap(c.from, 4000), ap(c.to, 53), []byte("payload"))
			r := mustRouted(t, b)
			if !pkt.RewriteRouted(b, r, dst, c.outer, netip.Addr{}) {
				t.Fatalf("%s dst=%v: rewrite failed", c.from, dst)
			}
			after := mustRouted(t, b) // checksums are still valid
			side := after.Flow.Src
			if dst {
				side = after.Flow.Dst
			}
			if side.Addr() != c.outer {
				t.Errorf("%s dst=%v: endpoint is %s, want %s", c.from, dst, side.Addr(), c.outer)
			}
			other := after.Flow.Dst
			if dst {
				other = after.Flow.Src
			}
			if wantOther := map[bool]netip.Addr{false: c.to, true: c.from}[dst]; other.Addr() != wantOther {
				t.Errorf("%s dst=%v: the other endpoint changed to %s", c.from, dst, other.Addr())
			}
		}
	}
}

func TestRewriteRoutedQuote(t *testing.T) {
	for _, c := range []struct {
		name         string
		host, remote netip.Addr
		router       netip.Addr
		newHost      netip.Addr
	}{
		{"IPv4", addr4A, addr4B, netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("10.0.0.7")},
		{"IPv6", addr6A, addr6B, netip.MustParseAddr("2001:db8:ffff::1"), netip.MustParseAddr("fd00::7")},
	} {
		t.Run(c.name, func(t *testing.T) {
			quoted := pkt.UDPPacket(ap(c.host, 4000), ap(c.remote, 53), []byte("payload"))
			b := icmpErrorAbout(c.router, quoted)
			r := mustRouted(t, b)
			if r.Quote == nil {
				t.Fatal("an ICMP error must carry its quote")
			}
			// Deliver the error to the translated host: the outer destination
			// and the quote's source (the opposite endpoint) both change.
			if !pkt.RewriteRouted(b, r, true, c.newHost, c.newHost) {
				t.Fatal("rewrite failed")
			}
			after := mustRouted(t, b) // the ICMP checksum and the quote still verify
			h, _ := pkt.ParseIP(b)
			if h.Dst != c.newHost || h.Src != c.router {
				t.Errorf("outer is %s to %s, want %s to %s", h.Src, h.Dst, c.router, c.newHost)
			}
			if after.Flow.Src.Addr() != c.newHost || after.Flow.Dst.Addr() != c.remote {
				t.Errorf("quote flow %v, want %s to %s", after.Flow, c.newHost, c.remote)
			}
			if after.Flow.Src.Port() != 4000 || after.Flow.Dst.Port() != 53 {
				t.Errorf("ports changed: %v", after.Flow)
			}
		})
	}
}

func TestRewriteRoutedRefusesOtherFamily(t *testing.T) {
	b := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), []byte("x"))
	want := append([]byte{}, b...)
	if pkt.RewriteRouted(b, mustRouted(t, b), false, addr6A, netip.Addr{}) {
		t.Error("an IPv6 address replaced an IPv4 endpoint")
	}
	if string(b) != string(want) {
		t.Error("a refused rewrite changed the packet")
	}
}

func ExampleRewriteRouted() {
	packet := pkt.UDPPacket(netip.MustParseAddrPort("192.0.2.10:4000"), netip.MustParseAddrPort("198.51.100.20:53"), []byte("query"))
	routed, ok := pkt.ParseRouted(packet)
	if !ok {
		return
	}
	// Source NAT: replace the source address; checksums are updated in place.
	ok = pkt.RewriteRouted(packet, routed, false, netip.MustParseAddr("203.0.113.7"), netip.Addr{})
	h, _ := pkt.ParseIP(packet)
	_, valid := pkt.ParseRouted(packet)
	fmt.Println(ok, h.Src, valid)
	// Output: true 203.0.113.7 true
}
