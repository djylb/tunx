package pkt_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"testing"

	"github.com/djylb/tunx/pkt"
)

var (
	fragRouter4 = netip.MustParseAddr("203.0.113.7")
	fragRouter6 = netip.MustParseAddr("2001:db8:42::7")
)

func setFragQuoteHeader(p []byte) {
	p[6], p[8] = 0x40, 37
	binary.BigEndian.PutUint16(p[10:12], 0)
	binary.BigEndian.PutUint16(p[10:12], pkt.Checksum(p[:20], 0))
}

func fragNeeded(quote []byte, mtu uint16) []byte {
	msg := append([]byte{3, 4, 0, 0, 0, 0, 0, 0}, quote...)
	binary.BigEndian.PutUint16(msg[6:8], mtu)
	binary.BigEndian.PutUint16(msg[2:4], pkt.Checksum(msg, 0))
	return pkt.IPv4Packet(fragRouter4, addr4A, pkt.ProtoICMP, msg)
}

func translateFragNeeded(b []byte) []byte {
	return pkt.TranslateFragNeeded(b, fragRouter6, addr6A, addr6A, addr6B, 0)
}

func TestTranslateFragNeededUDP(t *testing.T) {
	payload := bytes.Repeat([]byte{1, 2, 3, 4}, 350)
	p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), payload)
	p[1] = 0xb9
	setFragQuoteHeader(p)
	mustRouted(t, p)
	b := fragNeeded(p[:28], 1300)
	b[1], b[8] = 0x17, 42
	binary.BigEndian.PutUint16(b[10:12], 0)
	binary.BigEndian.PutUint16(b[10:12], pkt.Checksum(b[:20], 0))
	before := bytes.Clone(b)
	if got := mustRouted(t, b); len(b) != 56 || len(got.Quote) != 28 || binary.BigEndian.Uint16(got.Quote[2:4]) != 1428 {
		t.Fatalf("invalid reproduction, outer length %d, quote length %d", len(b), len(got.Quote))
	}

	out := translateFragNeeded(b)
	r := mustRouted(t, out)
	h, _ := pkt.ParseIP(out)
	icmp := out[40:]
	if h.Src != fragRouter6 || h.Dst != addr6A || h.Proto != pkt.ProtoICMPv6 ||
		icmp[0] != 2 || icmp[1] != 0 || binary.BigEndian.Uint32(icmp[4:8]) != 1320 {
		t.Fatalf("outer header %+v, ICMP %x", h, icmp[:8])
	}
	if pkt.Checksum(icmp, pkt.Pseudo6(fragRouter6, addr6A, pkt.ProtoICMPv6, len(icmp))) != 0 {
		t.Fatal("invalid ICMPv6 checksum")
	}
	if len(out) != 96 || binary.BigEndian.Uint16(out[4:6]) != 56 ||
		len(r.Quote) != 48 || binary.BigEndian.Uint16(r.Quote[4:6]) != 1408 {
		t.Fatalf("lengths: outer %d/%d, quoted %d/%d", len(out), binary.BigEndian.Uint16(out[4:6]),
			len(r.Quote), binary.BigEndian.Uint16(r.Quote[4:6]))
	}
	if out[7] != 41 || r.Quote[7] != 37 || out[0] != 0x61 || out[1] != 0x70 ||
		r.Quote[0] != 0x6b || r.Quote[1] != 0x90 {
		t.Fatalf("outer %x, quoted %x", out[:8], r.Quote[:8])
	}
	src, dst := ap(addr6A, 4000), ap(addr6B, 53)
	if r.Flow.Src != src || r.Flow.Dst != dst || r.Flow.Proto != pkt.ProtoUDP {
		t.Fatalf("translated quote flow %+v", r.Flow)
	}
	want := pkt.UDPPacket(src, dst, payload)
	if !bytes.Equal(r.Quote[40:], want[40:48]) {
		t.Fatalf("quoted UDP header %x, want %x", r.Quote[40:], want[40:48])
	}
	out[len(out)-1] ^= 1
	if !bytes.Equal(b, before) {
		t.Fatal("translation mutated or shares bytes with input")
	}
}

func TestTranslateFragNeededQuoteBoundaries(t *testing.T) {
	payload := bytes.Repeat([]byte{0x35, 0x7a}, 700)
	p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), payload)
	setFragQuoteHeader(p)
	want := pkt.UDPPacket(ap(addr6A, 4000), ap(addr6B, 53), payload)
	for _, n := range []int{0, 19, 20, 27, 28, 29, 1211, 1212, 1213, 1428, 1429} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			quote := append(bytes.Clone(p), 0)[:n]
			out := translateFragNeeded(fragNeeded(quote, 1300))
			if n < 28 || n > len(p) {
				if out != nil {
					t.Fatal("accepted a short or overlong quote")
				}
				return
			}
			r := mustRouted(t, out)
			gotLen := min(n+20, 1232)
			if len(out) != 48+gotLen || int(binary.BigEndian.Uint16(out[4:6])) != len(out)-40 ||
				len(r.Quote) != gotLen || binary.BigEndian.Uint16(r.Quote[4:6]) != 1408 ||
				!bytes.Equal(r.Quote[40:], want[40:gotLen]) {
				t.Fatalf("outer length %d, quote length %d, declared quote payload %d", len(out), len(r.Quote), binary.BigEndian.Uint16(r.Quote[4:6]))
			}
		})
	}

	// A full UDP quote permits computing a missing checksum even if the PTB
	// can only carry a prefix of the translated datagram.
	checksum := binary.BigEndian.Uint16(p[26:28])
	clear(p[26:28])
	mustRouted(t, p)
	zero := mustRouted(t, translateFragNeeded(fragNeeded(p, 1300))).Quote
	if !bytes.Equal(zero[40:], want[40:len(zero)]) {
		t.Fatalf("UDP checksum %x, want %x", zero[46:48], want[46:48])
	}
	if translateFragNeeded(fragNeeded(p[:len(p)-1], 1300)) != nil {
		t.Fatal("translated a UDP quote with missing payload and no checksum")
	}
	binary.BigEndian.PutUint16(p[26:28], checksum)
	p[28] ^= 1
	if translateFragNeeded(fragNeeded(p, 1300)) != nil {
		t.Fatal("translated a complete UDP quote with a bad checksum")
	}
}

func TestTranslateFragNeededAddresses(t *testing.T) {
	p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), make([]byte, 1400))
	setFragQuoteHeader(p)
	b := fragNeeded(p[:28], 1300)
	for _, a := range []netip.Addr{
		{}, addr4A, netip.MustParseAddr("::ffff:192.0.2.10"), addr6A.WithZone("eth0"),
		netip.IPv6Unspecified(), netip.IPv6Loopback(), netip.MustParseAddr("ff02::1"),
	} {
		if pkt.TranslateFragNeeded(b, a, addr6A, addr6A, addr6B, 0) != nil ||
			pkt.TranslateFragNeeded(b, fragRouter6, a, a, addr6B, 0) != nil ||
			pkt.TranslateFragNeeded(b, fragRouter6, addr6A, addr6A, a, 0) != nil {
			t.Errorf("accepted address %v", a)
		}
	}
	if pkt.TranslateFragNeeded(b, fragRouter6, addr6A, addr6B, addr6B, 0) != nil {
		t.Error("accepted a different destination and quote source")
	}
}

func TestTranslateFragNeededMTU(t *testing.T) {
	tests := []struct {
		total int
		mtu   uint16
		want  uint32 // zero means reject
	}{
		{1428, 0, 1280}, {1492, 0, 1280}, {1493, 0, 1492}, {1500, 0, 1492}, {1501, 0, 1500},
		{1428, 67, 0}, {1428, 68, 1280}, {1428, 1259, 1280}, {1428, 1260, 1280}, {1428, 1261, 1281},
		{1428, 1428, 0}, {65535, 65534, 65554}, {65535, 65535, 0}, {65535, 0, 32000},
	}
	for _, c := range tests {
		t.Run(fmt.Sprintf("total=%d/mtu=%d", c.total, c.mtu), func(t *testing.T) {
			p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), make([]byte, c.total-28))
			setFragQuoteHeader(p)
			out := translateFragNeeded(pkt.TooBig(p, int(c.mtu)))
			if c.want == 0 {
				if out != nil {
					t.Fatal("accepted an invalid MTU")
				}
				return
			}
			mustRouted(t, out)
			if mtu := binary.BigEndian.Uint32(out[44:48]); mtu != c.want {
				t.Errorf("MTU %d, want %d", mtu, c.want)
			}
		})
	}
}

func TestTranslateFragNeededNextHopMTU(t *testing.T) {
	p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), make([]byte, 1500))
	setFragQuoteHeader(p)
	for _, c := range []struct {
		name string
		cap  int
		want uint32
		mtu  uint16
	}{
		{name: "no cap", mtu: 1300, want: 1320},
		{name: "reported MTU smaller", cap: 1350, mtu: 1300, want: 1320},
		{name: "next hop smaller", cap: 1350, mtu: 1400, want: 1350},
		{name: "IPv6 minimum", cap: 1200, mtu: 1400, want: 1280},
		{name: "old style report", cap: 1350, want: 1350},
		{name: "negative cap", cap: -1, mtu: 1300},
		{name: "invalid report remains invalid", cap: 1350, mtu: 1528},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := pkt.TranslateFragNeeded(fragNeeded(p[:28], c.mtu), fragRouter6, addr6A, addr6A, addr6B, c.cap)
			if c.want == 0 {
				if out != nil {
					t.Fatal("accepted invalid MTU input")
				}
				return
			}
			mustRouted(t, out)
			if mtu := binary.BigEndian.Uint32(out[44:48]); mtu != c.want {
				t.Fatalf("MTU %d, want %d", mtu, c.want)
			}
		})
	}
}

func TestTranslateFragNeededRejectsMalformed(t *testing.T) {
	p := pkt.UDPPacket(ap(addr4A, 4000), ap(addr4B, 53), make([]byte, 1400))
	setFragQuoteHeader(p)
	good := fragNeeded(p[:28], 1300)
	for _, c := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"IP checksum", func(b []byte) { b[10] ^= 1 }},
		{"ICMP checksum", func(b []byte) { b[22] ^= 1 }},
		{"quoted IP checksum", func(b []byte) { b[38] ^= 1 }},
		{"quoted UDP length", func(b []byte) { b[53] ^= 1 }},
		{"DF clear", func(b []byte) { b[34] = 0 }},
		{"wrong code", func(b []byte) { b[21] = 3 }},
		{"unsupported ICMP extension", func(b []byte) { b[25] = 7 }},
		{"outer destination differs from quote source", func(b []byte) { b[19] ^= 1 }},
		{"expired TTL", func(b []byte) { b[8] = 0 }},
		{"last hop", func(b []byte) { b[8] = 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := bytes.Clone(good)
			c.mutate(b)
			if c.name == "DF clear" {
				clear(b[38:40])
				binary.BigEndian.PutUint16(b[38:40], pkt.Checksum(b[28:48], 0))
			}
			if c.name != "ICMP checksum" {
				clear(b[22:24])
				binary.BigEndian.PutUint16(b[22:24], pkt.Checksum(b[20:], 0))
			}
			if c.name != "IP checksum" {
				clear(b[10:12])
				binary.BigEndian.PutUint16(b[10:12], pkt.Checksum(b[:20], 0))
			}
			if translateFragNeeded(b) != nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestTranslateFragNeededOtherRoutedQuotes(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 1001)
	t.Run("TCP", func(t *testing.T) {
		p := tcpPacket(ap(addr4A, 4000), ap(addr4B, 53), 0x18, payload)
		setFragQuoteHeader(p)
		want := tcpPacket(ap(addr6A, 4000), ap(addr6B, 53), 0x18, payload)
		for _, n := range []int{28, 36, 37, 38, len(p)} {
			out := translateFragNeeded(fragNeeded(p[:n], 900))
			if n == 37 {
				if out != nil {
					t.Fatal("accepted half a TCP checksum")
				}
				continue
			}
			r := mustRouted(t, out)
			if !bytes.Equal(r.Quote[40:], want[40:n+20]) {
				t.Fatalf("TCP quote differs for %d bytes", n)
			}
		}
	})
	for _, echoType := range []byte{8, 0} {
		t.Run(fmt.Sprintf("echo type %d", echoType), func(t *testing.T) {
			msg := append([]byte{echoType, 0, 0, 0, 0x13, 0xab, 0, 5}, payload...)
			binary.BigEndian.PutUint16(msg[2:4], pkt.Checksum(msg, 0))
			p := pkt.IPv4Packet(addr4A, addr4B, pkt.ProtoICMP, msg)
			setFragQuoteHeader(p)
			msg[0] = 128
			if echoType == 0 {
				msg[0] = 129
			}
			want := icmpv6(addr6A, addr6B, 37, msg)
			for _, n := range []int{28, len(p)} {
				r := mustRouted(t, translateFragNeeded(fragNeeded(p[:n], 900)))
				if !bytes.Equal(r.Quote, want[:n+20]) {
					t.Fatalf("echo quote differs for %d bytes", n)
				}
			}
		})
	}
}
