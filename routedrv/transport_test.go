package routedrv

import (
	"net/netip"
	"runtime"
	"testing"

	"github.com/djylb/tunx"
)

func transportConfig() tunx.RouteConfig {
	return tunx.RouteConfig{Table: 121, BlockTable: 122, PriorityBase: 18200, Mark: tunx.Mark{Value: 1, Mask: 1}}
}

func TestTransportInterfaceRejectsBadInput(t *testing.T) {
	bad := transportConfig()
	bad.Table = 0
	for name, c := range map[string]struct {
		cfg  tunx.RouteConfig
		addr netip.Addr
	}{
		"invalid address":     {transportConfig(), netip.Addr{}},
		"unspecified address": {transportConfig(), netip.IPv4Unspecified()},
		"unspecified mapped":  {transportConfig(), netip.MustParseAddr("::ffff:0.0.0.0")},
		"invalid config":      {bad, netip.MustParseAddr("192.0.2.1")},
	} {
		if i, err := TransportInterface(c.cfg, c.addr); err == nil {
			t.Errorf("%s: got interface %d, want an error", name, i)
		}
	}
}

func TestTransportInterfaceDefaultRoute(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		// Linux selects the original path with a socket mark.
		if i, err := TransportInterface(transportConfig(), netip.MustParseAddr("192.0.2.1")); err != nil || i != 0 {
			t.Fatalf("interface = %d, %v; want 0", i, err)
		}
	case "darwin", "windows":
		i, err := TransportInterface(transportConfig(), netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			t.Skipf("no default route on this host: %v", err)
		}
		if i <= 0 {
			t.Fatalf("interface index = %d", i)
		}
	default:
		if _, err := TransportInterface(transportConfig(), netip.MustParseAddr("192.0.2.1")); err == nil {
			t.Fatal("unsupported platform must report an error")
		}
	}
}

func TestTransportPaths(t *testing.T) {
	paths, err := ReadTransportPaths(transportConfig())
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		if err == nil {
			t.Fatal("unsupported platform must report an error")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "127.0.0.1"} {
		a := netip.MustParseAddr(s)
		want, wantErr := TransportInterface(transportConfig(), a)
		if got, e := paths.Interface(a); got != want || (e == nil) != (wantErr == nil) {
			t.Errorf("%s: interface %d, %v; want %d, %v", s, got, e, want, wantErr)
		}
	}
	for _, a := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.MustParseAddr("fe80::1%1")} {
		if _, err = paths.Interface(a); err == nil {
			t.Errorf("accepted %q", a)
		}
	}
}

func TestUpdatePolicyNeedsClaim(t *testing.T) {
	peers := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443")}
	if err := UpdatePolicy(transportConfig(), tunx.RoutePolicy{TransportPeers: peers}); err == nil {
		t.Fatal("peers set without a claim")
	}
	bad := transportConfig()
	bad.Table = 0
	if err := UpdatePolicy(bad, tunx.RoutePolicy{TransportPeers: peers}); err == nil {
		t.Fatal("peers set with an invalid config")
	}
}
