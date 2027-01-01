package routedrv

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
	"github.com/djylb/tunx/tundrv"
)

// The listeners are open only while the guard blocks and its owner lives.
func TestListenRules(t *testing.T) {
	p, _ := fakeNativePolicy(t, nil)
	p.live.Listeners = []tunx.Listener{
		{Addr: netip.MustParseAddrPort("[::]:7000")}, {Addr: netip.MustParseAddrPort("0.0.0.0:7000"), UDP: true}, {Addr: netip.MustParseAddrPort("192.0.2.1:7001")},
	}
	want := "pass in proto tcp from any to any port = 7000 flags S/SA keep state\n" +
		"pass in inet proto udp from any to any port = 7000 keep state\n" +
		"pass in inet proto tcp from any to 192.0.2.1 port = 7001 flags S/SA keep state\n"
	for _, block := range []bool{true, false} {
		f := firewall{guard: &guardRules{block: block}}
		rules, steer, err := f.render(p)
		if err != nil || strings.HasPrefix(rules, want) != block || strings.Contains(f.rest(p, rules, steer), "pass in") {
			t.Fatalf("%v\n%s", err, rules)
		}
		cmd := exec.CommandContext(t.Context(), "/sbin/pfctl", "-n", "-o", "none", "-R", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%s", out)
		}
	}
}

func TestListenerStates(t *testing.T) {
	near, far := netip.MustParseAddrPort("192.0.2.1:7000"), netip.MustParseAddrPort("198.51.100.9:50000")
	for name, tc := range map[string]struct {
		listener  tunx.Listener
		direction byte
		want      bool
	}{
		"any":           {tunx.Listener{Addr: netip.MustParseAddrPort("[::]:7000")}, 1, true},
		"its address":   {tunx.Listener{Addr: near}, 1, true},
		"other address": {tunx.Listener{Addr: netip.MustParseAddrPort("192.0.2.2:7000")}, 1, false},
		"other port":    {tunx.Listener{Addr: netip.MustParseAddrPort("0.0.0.0:7001")}, 1, false},
		"udp":           {tunx.Listener{Addr: near, UDP: true}, 1, false},
		"outbound":      {tunx.Listener{Addr: near}, pfOut, false},
	} {
		var state [pfStateSize]byte
		state[pfFamily], state[pfProtocol], state[pfDirection] = unix.AF_INET, unix.IPPROTO_TCP, tc.direction
		for at, ap := range map[int]netip.AddrPort{pfLAN: near, pfExternalLAN: far} {
			copy(state[at:], ap.Addr().AsSlice())
			binary.BigEndian.PutUint16(state[at+16:], ap.Port())
		}
		kill, ok := inboundKill([]tunx.Listener{tc.listener}, state[:])
		if ok != tc.want || ok && (binary.BigEndian.Uint16(kill.src.xport[:]) != far.Port() || binary.BigEndian.Uint16(kill.dst.xport[:]) != near.Port()) {
			t.Errorf("%s: %t", name, ok)
		}
	}
}

// Peers that nobody named get an answer from the listeners alone, and only
// after they asked. Without the listeners that ends, also for those.
func TestNativeListeners(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev := openCIDevice(t)
	_, _, g := openCIPolicy(t, dev.(interface{ Name() string }).Name(), ciPolicy())
	uplink, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uplink.Close() })
	wait := addressNotifications(t)
	own := []netip.Prefix{netip.MustParsePrefix("198.18.94.1/24"), netip.MustParsePrefix("2001:db8:94::1/64")}
	for {
		a, e := uplink.(tunx.Configurable).Configure(1, own, nil)
		if e == nil {
			break
		}
		if a.V4 != 1 {
			t.Fatal(e)
		}
		wait()
	}
	type answer struct {
		pkt.Header
		device string
	}
	answers := make(chan answer, 64)
	for name, d := range map[string]tunx.Device{"uplink": uplink, "tunnel": dev} {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, e := d.Read(buf)
				if e != nil {
					return
				}
				if h, ok := pkt.ParseIP(buf[:n]); ok {
					answers <- answer{h, name}
				}
			}
		}()
	}
	var listeners []tunx.Listener
	var echoes []*net.UDPConn
	for _, network := range []string{"4", "6"} {
		ln, e := net.Listen("tcp"+network, ":0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = ln.Close() })
		c, e := net.ListenUDP("udp"+network, nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = c.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				n, peer, readErr := c.ReadFromUDPAddrPort(buf)
				if readErr != nil {
					return
				}
				_, _ = c.WriteToUDPAddrPort(buf[:n], peer)
			}
		}()
		echoes = append(echoes, c)
		any4or6 := netip.IPv4Unspecified()
		if network == "6" {
			any4or6 = netip.IPv6Unspecified()
		}
		listeners = append(listeners, tunx.Listener{Addr: netip.AddrPortFrom(any4or6, uint16(ln.Addr().(*net.TCPAddr).Port))},
			tunx.Listener{Addr: netip.AddrPortFrom(any4or6, uint16(c.LocalAddr().(*net.UDPAddr).Port)), UDP: true})
	}
	source := uint16(51000)
	// ask sends the first packet of a connection from a peer and reports the
	// device that the answer left by, if one came.
	ask := func(i int, l tunx.Listener, src netip.Addr, timeout time.Duration) string {
		t.Helper()
		source++
		proto, b := byte(6), make([]byte, 20)
		binary.BigEndian.PutUint32(b[4:], 1)
		b[12], b[13] = 5<<4, 2 // SYN
		binary.BigEndian.PutUint16(b[14:], 65535)
		sum := 16
		if l.UDP {
			proto, b, sum = 17, make([]byte, 12), 6
			binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		}
		binary.BigEndian.PutUint16(b, source)
		binary.BigEndian.PutUint16(b[2:], l.Addr.Port())
		dst := own[i/2].Addr()
		binary.BigEndian.PutUint16(b[sum:], pkt.Checksum(b, pkt.Pseudo6(src, dst, proto, len(b))))
		packet := pkt.IPv4Packet
		if src.Is6() {
			packet = pkt.IPv6Packet
		}
		if _, e := uplink.Write(packet(src, dst, proto, b)); e != nil {
			t.Fatal(e)
		}
		end := time.After(timeout)
		for {
			select {
			case a := <-answers:
				if a.Dst == src && a.DstPort == source && a.Proto == proto {
					return a.device
				}
				if a.DstPort == 9 {
					t.Fatal("the listener sent first, by the", a.device)
				}
			case <-end:
				return ""
			}
		}
	}
	round := func(step, want string) {
		t.Helper()
		timeout := 5 * time.Second
		if want == "" {
			timeout = time.Second
		}
		for i, l := range listeners {
			if got := ask(i, l, own[i/2].Addr().Next(), timeout); got != want {
				t.Errorf("%s: answer of %v by %q, want %q", step, l, got, want)
			}
		}
	}
	update := func(l []tunx.Listener) {
		t.Helper()
		if e := UpdatePolicy(ciPolicy(), tunx.RoutePolicy{TransportPeers: ciPolicy().TransportPeers, Listeners: l}); e != nil {
			t.Fatal(e)
		}
	}
	round("no block", "uplink")
	if err = g.SetBlock(true); err != nil {
		t.Fatal(err)
	}
	round("blocked", "")
	update(listeners)
	round("listening", "uplink")
	// A peer that did not ask, from the same ports.
	for i, c := range echoes {
		_, _ = c.WriteToUDPAddrPort([]byte("first"), netip.AddrPortFrom(own[i].Addr().Next(), 9))
	}
	round("after it sent", "uplink")
	// The tunnel covers the peer, and the listener is not bound.
	for i, l := range listeners {
		t.Logf("a peer that the tunnel covers: %v answers by %q", l, ask(i, l, ciVia[i/2].Addr().Next(), time.Second))
	}
	ended := slices.Clone(listeners)
	update(nil)
	round("no longer listening", "")
	states, err := pf("-s", "states")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ended {
		if port := l.Addr.String()[strings.LastIndex(l.Addr.String(), ":"):]; strings.Contains(states, port+" ") {
			t.Errorf("connections of %v stay", l)
		}
	}
}
