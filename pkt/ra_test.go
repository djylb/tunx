package pkt

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// Exercise the same parser used by the LAN admission check and the TAP.
func TestRouterAdvertisementPrefixOptions(t *testing.T) {
	src := netip.MustParseAddr("fe80::a")
	ip := func(n int, mutate func([]byte)) []byte {
		t.Helper()
		icmp := make([]byte, 16+n*32)
		icmp[0] = 134
		binary.BigEndian.PutUint16(icmp[6:], 20)
		for i := range n {
			opt := icmp[16+i*32:]
			opt[0], opt[1], opt[2], opt[3] = 3, 4, 64, 0xc0
			binary.BigEndian.PutUint32(opt[4:], 30)
			binary.BigEndian.PutUint32(opt[8:], 12)
			opt[16], opt[17] = 0xfd, byte(i)
		}
		if mutate != nil {
			mutate(icmp)
		}
		binary.BigEndian.PutUint16(icmp[2:], Checksum(icmp, Pseudo6(src, AllNodes, ProtoICMPv6, len(icmp))))
		// A destination-options header precedes ICMPv6.
		b := IPv6Packet(src, AllNodes, 60, append([]byte{ProtoICMPv6, 0, 0, 0, 0, 0, 0, 0}, icmp...))
		b[7] = 255
		return b
	}
	b := ip(2, nil)
	ra, ok := ParseRouterAdvertisement(b)
	if !ok || ra.Router != src || ra.Lifetime != 20*time.Second || len(ra.Prefixes) != 2 || ra.ICMPOffset != 48 {
		t.Fatal(ra)
	}
	p := ra.Prefixes[1]
	if p.Prefix != netip.MustParsePrefix("fd01::/64") || !p.OnLink || !p.Autonomous || p.Valid != 30*time.Second || p.Preferred != 12*time.Second || p.Offset != 96 {
		t.Fatal(p)
	}
	for _, bad := range [][]byte{
		b[:len(b)-1],
		ip(1, func(b []byte) { b[17] = 0 }),
		ip(1, func(b []byte) { b[17] = 5 }),
		ip(1, func(b []byte) { b[18] = 129 }),
		ip(1, func(b []byte) { binary.BigEndian.PutUint32(b[24:], 100) }),
	} {
		if !IsRouterAdvertisement(bad) {
			t.Fatal("malformed RA escaped classification")
		}
		if _, valid := ParseRouterAdvertisement(bad); valid {
			t.Fatal("accepted malformed RA")
		}
	}
	b[7] = 64
	if _, ok := ParseRouterAdvertisement(b); ok {
		t.Fatal("accepted routed ND")
	}
}
