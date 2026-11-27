//go:build windows

package tundrv

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx"
)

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

func hasAddr(luid uint64, a netip.Addr) bool {
	var t *windows.MibUnicastIpAddressTable
	if windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &t) != nil {
		return false
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	for _, r := range unsafe.Slice(&t.Table[0], t.NumEntries) {
		if r.InterfaceLuid == luid && sockaddrAddr(unsafe.Pointer(&r.Address)) == a {
			return true
		}
	}
	return false
}

func hasRoute(luid uint64, p netip.Prefix) bool {
	var t *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_UNSPEC, &t) != nil {
		return false
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	for _, r := range unsafe.Slice(&t.Table[0], t.NumEntries) {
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
	if !windows.GetCurrentProcessToken().IsElevated() {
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
	if err := x.SetMTU(1280); err != nil || x.MTU() != 1280 {
		t.Fatalf("updated MTU %d, err %v", x.MTU(), err)
	}
	a4, a6 := netip.MustParsePrefix("198.18.77.2/24"), netip.MustParsePrefix("fd7e:4e50:5ac::2/64")
	r4, r6 := netip.MustParsePrefix("198.19.77.0/24"), netip.MustParsePrefix("fd7e:4e50:5ad::/64")
	cf := pd.(tunx.Configurable)
	if _, err := cf.Configure(1, []netip.Prefix{a4, a6}, []netip.Prefix{r4, r6}); err != nil {
		t.Fatal(err)
	}
	if !hasAddr(x.plat.luid, a4.Addr()) || !hasAddr(x.plat.luid, a6.Addr()) {
		t.Fatal("addresses missing")
	}
	for _, p := range []netip.Prefix{r4, r6, a4.Masked(), a6.Masked()} {
		if !hasRoute(x.plat.luid, p) {
			t.Fatalf("no route %v on %s", p, x.name)
		}
	}
	if _, err := cf.Configure(2, []netip.Prefix{a4}, nil); err != nil {
		t.Fatal(err)
	}
	if hasAddr(x.plat.luid, a6.Addr()) || hasRoute(x.plat.luid, r4) || hasRoute(x.plat.luid, r6) {
		t.Fatal("removed address or routes still present")
	}
}
