//go:build windows

package tundrv

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx"
)

func TestWindowsDNSReadback(t *testing.T) {
	system := netip.AddrFrom16([16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 1})
	v4 := netip.MustParseAddr("192.0.2.53")
	v6 := netip.MustParseAddr("2001:db8::53")
	for _, tc := range []struct {
		name                  string
		configured, effective []netip.Addr
		want                  []netip.Addr
		conflict              bool
	}{
		{name: "built-in only", effective: []netip.Addr{system}},
		{name: "explicit built-in", configured: []netip.Addr{system}, effective: []netip.Addr{system}, want: []netip.Addr{system}},
		{name: "both families", configured: []netip.Addr{v4, v6}, effective: []netip.Addr{v4, v6, system}, want: []netip.Addr{v4, v6}},
		{name: "unclaimed effective IPv4", effective: []netip.Addr{v4, system}, want: []netip.Addr{v4}},
		{name: "unclaimed effective IPv6", effective: []netip.Addr{v6, system}, want: []netip.Addr{v6}},
		{name: "unexpected effective DNS", configured: []netip.Addr{system}, effective: []netip.Addr{v6}, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := trackedWindowsDNS(tc.configured, tc.effective)
			if errors.Is(err, errExternalWindowsDNS) != tc.conflict || !slices.Equal(got, tc.want) {
				t.Fatalf("readback differs: %v", err)
			}
		})
	}
}

func TestWindowsSockaddr(t *testing.T) {
	var b [28]byte
	for _, s := range []string{"198.18.0.1", "fd7e::1"} {
		a := netip.MustParseAddr(s)
		putSockaddr(unsafe.Pointer(&b), a)
		if got := sockaddrAddr(unsafe.Pointer(&b)); got != a {
			t.Fatalf("%v round-trips to %v", a, got)
		}
	}
}

// A release build's embedded DLL matches its pinned sum (a build without
// it has none: nothing to check).
func TestWindowsEmbeddedWintun(t *testing.T) {
	dll, sum, err := embeddedWintun()
	if err != nil {
		t.Fatal(err)
	}
	if dll == nil {
		t.Skip("no wintun.dll embedded (scripts/fetch-wintun.sh not run)")
	}
	if len(sum) != 64 {
		t.Fatal(sum)
	}
}

func hasAddr(t *testing.T, luid uint64, a netip.Addr) bool {
	t.Helper()
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &table); err != nil {
		t.Fatal(err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, r := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		if r.InterfaceLuid == luid && sockaddrAddr(unsafe.Pointer(&r.Address)) == a {
			return true
		}
	}
	return false
}

func hasRoute(t *testing.T, luid uint64, p netip.Prefix) bool {
	t.Helper()
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		t.Fatal(err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, r := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		if r.InterfaceLuid == luid && int(r.DestinationPrefix.PrefixLength) == p.Bits() &&
			sockaddrAddr(unsafe.Pointer(&r.DestinationPrefix.Prefix)) == p.Addr() {
			return true
		}
	}
	return false
}

// TestWindowsWintunElevated creates a Wintun adapter, sets addresses and
// routes on it, changes them and closes it (elevated only; it touches
// nothing but its own adapter).
func TestWindowsWintunElevated(t *testing.T) {
	if !elevated() {
		t.Skip("needs an elevated process")
	}
	if err := loadWintun(); errors.Is(err, errNoWintun) {
		t.Skip("no wintun.dll embedded, next to the test binary or in System32")
	}
	if c := (&Driver{}).Detect(); !c.TUN {
		t.Fatalf("TUN not detected: %v", c.WhyTUN)
	} else {
		t.Logf("detection: %+v", c)
	}
	pd, err := (&Driver{}).OpenTUN(tunx.TunConfig{Name: "tun-t%d", MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	x := pd.(*dev)
	defer func() {
		_ = pd.Close()
		if _, err := net.InterfaceByName(x.name); err == nil {
			t.Errorf("%s still exists after Close", x.name)
		}
	}()
	ifi, err := net.InterfaceByName(x.name)
	if err != nil {
		t.Fatal(err)
	}
	if ifi.MTU != 1400 {
		t.Errorf("MTU %d", ifi.MTU)
	}
	a4, a6, r4, r6, cf := configureDualStack(t, pd, x, nil)
	if !hasAddr(t, x.plat.luid, a4.Addr()) || !hasAddr(t, x.plat.luid, a6.Addr()) {
		t.Fatal("addresses missing")
	}
	for _, p := range []netip.Prefix{r4, r6, a4.Masked(), a6.Masked()} {
		if !hasRoute(t, x.plat.luid, p) {
			t.Fatalf("no route %v on %s", p, x.name)
		}
	}
	if err := echoIPv4(pd, netip.AddrPortFrom(r4.Addr().Next(), 12345)); err != nil {
		t.Fatal(err)
	}
	if _, err := cf.Configure(2, []netip.Prefix{a4}, nil); err != nil {
		t.Fatal(err)
	}
	if hasAddr(t, x.plat.luid, a6.Addr()) || hasRoute(t, x.plat.luid, r4) || hasRoute(t, x.plat.luid, r6) {
		t.Fatal("removed address or routes still present")
	}
}

// Several adapters, and the Set-NetIPInterface of the forwarding hints, need
// Windows 8.
func TestWindowsVersions(t *testing.T) {
	for _, c := range []struct {
		major, minor uint32
		new          bool
	}{{6, 1, false}, {6, 0, false}, {6, 2, true}, {6, 3, true}, {10, 0, true}} {
		if singleAdapter(c.major, c.minor) == c.new {
			t.Errorf("%d.%d: several adapters allowed: %v, want %v", c.major, c.minor, !c.new, c.new)
		}
		v4, v6 := fwdHints(c.major, c.minor)
		if got := strings.Contains(v4+v6, "Set-NetIPInterface"); got != c.new {
			t.Errorf("%d.%d: %q %q", c.major, c.minor, v4, v6)
		}
		if !c.new && (!strings.Contains(v4, "IPEnableRouter") || !strings.Contains(v6, "netsh")) {
			t.Errorf("%d.%d: %q %q", c.major, c.minor, v4, v6)
		}
	}
}

func TestRouteTableReadFailure(t *testing.T) {
	read := func(uint16, **windows.MibIpForwardTable2) error { return windows.ERROR_BUSY }
	change := func(uint64, netip.Prefix, netip.Addr, uint32, bool) error {
		t.Fatal("installed route after failed lookup")
		return nil
	}
	o := winOps{readRoutes: read, changeRoute: change}
	for _, a := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if err := o.AddRoute(tunx.Route{Dst: netip.PrefixFrom(a, 0)}); !errors.Is(err, windows.ERROR_BUSY) {
			t.Fatal(err)
		}
	}
}

func TestInterfaceRows(t *testing.T) {
	rows, err := ifaceRows(windows.AF_INET)
	if err != nil || len(rows) == 0 {
		t.Fatal(len(rows), err)
	}
	for _, r := range rows {
		i, err := net.InterfaceByIndex(int(r.InterfaceIndex))
		if err != nil || r.Family != windows.AF_INET || r.InterfaceLuid == 0 || r.ForwardingEnabled > 1 || r.NlMtu == 0 {
			t.Error(i, r, err)
		}
	}
}
