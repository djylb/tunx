//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
	"github.com/djylb/tunx/tundrv"
)

// inbound is a host with listeners on every address, and two uplinks.
type inbound struct {
	t         *testing.T
	answers   chan inboundAnswer
	skip      func(u *inboundUplink, l inboundTarget) bool // of a round
	uplinks   []*inboundUplink
	listeners []tunx.Listener
	targets   []inboundTarget
	echoes    []*net.UDPConn
	source    uint16
}

type inboundAnswer struct {
	pkt.Header
	device string
}

// inboundTarget is a listener with the family of a peer, 0 for IPv4.
type inboundTarget struct {
	tunx.Listener
	family int
}

// inboundUplink has a default route of its own, and a router on it.
type inboundUplink struct {
	tunx.Device
	name     string
	own      [2]netip.Prefix // by family
	gateways [2]nativeRoute
}

func openInbound(t *testing.T, tunnel tunx.Device) *inbound {
	t.Helper()
	in := &inbound{t: t, answers: make(chan inboundAnswer, 64), source: 51000}
	collect := func(name string, d tunx.Device) {
		buf := make([]byte, 2048)
		for {
			n, e := d.Read(buf)
			if e != nil {
				return
			}
			if h, ok := pkt.ParseIP(buf[:n]); ok {
				in.answers <- inboundAnswer{h, name}
			}
		}
	}
	go collect("tunnel", tunnel)
	for _, u := range []*inboundUplink{
		{name: "first uplink", own: [2]netip.Prefix{netip.MustParsePrefix("198.18.94.1/24"), netip.MustParsePrefix("2001:db8:94::1/64")}},
		{name: "second uplink", own: [2]netip.Prefix{netip.MustParsePrefix("198.18.95.1/24"), netip.MustParsePrefix("2001:db8:95::1/64")}},
	} {
		var err error
		if u.Device, err = new(tundrv.Driver).OpenTUN(tunx.TunConfig{Name: "tunx-ci%d", MTU: 1400}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close() })
		wait := addressNotifications(t)
		for {
			a, e := u.Device.(tunx.Configurable).Configure(1, u.own[:], nil)
			if e == nil {
				break
			}
			if wait == nil || a.V4 != 1 {
				t.Fatal(e)
			}
			wait()
		}
		link, err := interfaceID(u.Device.(interface{ Name() string }).Name())
		if err != nil {
			t.Fatal(err)
		}
		u.gateways = [2]nativeRoute{
			{Link: link, Dst: netip.MustParsePrefix("0.0.0.0/0"), Gateway: u.own[0].Addr().Next(), Scoped: true},
			{Link: link, Dst: netip.MustParsePrefix("::/0"), Gateway: netip.MustParseAddr("fe80::1"), Scoped: true},
		}
		for _, row := range u.gateways {
			if err = changeRoute(row, true, ciPolicy().Table+1); err != nil {
				t.Fatal(err)
			}
		}
		// Windows first looks whether another host has the address.
		for _, own := range u.own {
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				ln, e := net.Listen("tcp", netip.AddrPortFrom(own.Addr(), 0).String())
				if e == nil {
					_ = ln.Close()
					break
				}
				if time.Now().After(end) {
					t.Fatal(e)
				}
			}
		}
		go collect(u.name, u)
		in.uplinks = append(in.uplinks, u)
	}
	// One of IPv4, and one of both families.
	for i, host := range []string{"0.0.0.0", "[::]"} {
		ln, e := net.Listen("tcp", host+":0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = ln.Close() })
		pc, e := net.ListenPacket("udp", host+":0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = pc.Close() })
		c := pc.(*net.UDPConn)
		answerFrom(t, c)
		in.echoes = append(in.echoes, c)
		for _, l := range []tunx.Listener{{Addr: ln.Addr().(*net.TCPAddr).AddrPort()}, {Addr: c.LocalAddr().(*net.UDPAddr).AddrPort(), UDP: true}} {
			in.listeners = append(in.listeners, l)
			for family := range i + 1 {
				in.targets = append(in.targets, inboundTarget{l, family})
			}
		}
	}
	return in
}

// ask sends the first packet of a connection from a peer, and reports the
// device that the answer left by, if one came.
func (in *inbound) ask(u *inboundUplink, l inboundTarget, src netip.Addr, timeout time.Duration) string {
	t := in.t
	t.Helper()
	in.source++
	proto, b := byte(6), make([]byte, 20)
	binary.BigEndian.PutUint32(b[4:], 1)
	b[12], b[13] = 5<<4, 2 // SYN
	binary.BigEndian.PutUint16(b[14:], 65535)
	sum := 16
	if l.UDP {
		proto, b, sum = 17, make([]byte, 12), 6
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	}
	binary.BigEndian.PutUint16(b, in.source)
	binary.BigEndian.PutUint16(b[2:], l.Addr.Port())
	dst := u.own[l.family].Addr()
	binary.BigEndian.PutUint16(b[sum:], pkt.Checksum(b, pkt.Pseudo6(src, dst, proto, len(b))))
	packet := pkt.IPv4Packet
	if src.Is6() {
		packet = pkt.IPv6Packet
	}
	b = packet(src, dst, proto, b)
	send := func() {
		if _, e := u.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	send()
	end, rto := time.After(timeout), time.Second
	var again <-chan time.Time
	if !l.UDP {
		again = time.After(rto)
	}
	for {
		select {
		case a := <-in.answers:
			if a.Dst == src && a.DstPort == in.source && a.Proto == proto {
				return a.device
			}
			if a.DstPort == 9 {
				t.Fatal("the listener sent first, by the", a.device)
			}
		case <-again: // as a TCP peer repeats its SYN
			send()
			rto *= 2
			again = time.After(rto)
		case <-end:
			return ""
		}
	}
}

// peer is a peer next to an uplink, or one in the range of the tunnel.
func (in *inbound) peer(u *inboundUplink, family int, covered bool) netip.Addr {
	if covered {
		return ciVia[family].Addr().Next()
	}
	return u.own[family].Addr().Next().Next()
}

// round asks every listener by every uplink.
func (in *inbound) round(step string, covered, answered bool) {
	in.t.Helper()
	for _, u := range in.uplinks {
		want, timeout := u.name, 4*time.Second
		if !answered {
			want, timeout = "", 500*time.Millisecond
		}
		for _, l := range in.targets {
			if in.skip != nil && in.skip(u, l) {
				continue
			}
			src := in.peer(u, l.family, covered)
			if got := in.ask(u, l, src, timeout); got != want {
				in.t.Errorf("%s: answer of %v to %v by %q, want %q", step, l, src, got, want)
			}
		}
	}
}
