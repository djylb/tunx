package routedrv

import (
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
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
// after they asked. Without the listeners that ends, also for those. The
// answer leaves by the uplink that the peer came in by, although the tunnel
// covers the peer.
func TestNativeListeners(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev := openCIDevice(t)
	_, _, g := openCIPolicy(t, dev.(interface{ Name() string }).Name(), ciPolicy())
	in := openInbound(t, dev)
	update := func(l []tunx.Listener) {
		t.Helper()
		if e := UpdatePolicy(ciPolicy(), tunx.RoutePolicy{TransportPeers: ciPolicy().TransportPeers, Listeners: l}); e != nil {
			t.Fatal(e)
		}
	}
	in.round("no block", false, true)
	in.round("no block", true, true)
	if err := g.SetBlock(true); err != nil {
		t.Fatal(err)
	}
	in.round("blocked", false, false)
	update(in.listeners)
	in.round("listening", false, true)
	in.round("listening", true, true)
	// A peer that did not ask, from the same ports.
	for i, c := range in.echoes {
		_, _ = c.WriteToUDPAddrPort([]byte("first"), netip.AddrPortFrom(in.uplinks[0].own[i].Addr().Next().Next(), 9))
	}
	in.round("after it sent", false, true)
	update(nil)
	in.round("no longer listening", false, false)
	states, err := pf("-s", "states")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range in.listeners {
		if port := l.Addr.String()[strings.LastIndex(l.Addr.String(), ":"):]; strings.Contains(states, port+" ") {
			t.Errorf("connections of %v stay", l)
		}
	}
}
