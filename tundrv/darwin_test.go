//go:build darwin

package tundrv

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/net/route"

	"github.com/djylb/tunx"
)

// The ioctl structures must match <net/if.h> and <netinet6/in6_var.h>
// (the request numbers encode their sizes).
func TestDarwinIoctlSizes(t *testing.T) {
	for name, got := range map[string]uintptr{
		"ifreq": unsafe.Sizeof(ifreqFlags{}), "ifaliasreq": unsafe.Sizeof(ifaliasreq{}),
		"in6_aliasreq": unsafe.Sizeof(in6Aliasreq{}), "in6_ifreq": unsafe.Sizeof(in6Ifreq{}),
	} {
		want := map[string]uintptr{"ifreq": 32, "ifaliasreq": 64, "in6_aliasreq": 128, "in6_ifreq": 288}[name]
		if got != want {
			t.Errorf("%s: %d bytes, want %d", name, got, want)
		}
	}
	for req, size := range map[uintptr]uintptr{siocAIFADDRIn6: unsafe.Sizeof(in6Aliasreq{}), siocDIFADDRIn6: unsafe.Sizeof(in6Ifreq{})} {
		if got := req >> 16 & 0x1fff; got != size {
			t.Errorf("request %#x encodes %d bytes, want %d", req, got, size)
		}
	}
}

func TestDarwinMask(t *testing.T) {
	if m := mask(netip.MustParsePrefix("10.0.0.0/20")); m != netip.MustParseAddr("255.255.240.0") {
		t.Fatal(m)
	}
	if m := mask(netip.MustParsePrefix("fd00::/65")); m != netip.MustParseAddr("ffff:ffff:ffff:ffff:8000::") {
		t.Fatal(m)
	}
}

// routedVia reports whether the main table has p on interface index.
func routedVia(t *testing.T, p netip.Prefix, index int) bool {
	t.Helper()
	af := syscall.AF_INET
	if p.Addr().Is6() {
		af = syscall.AF_INET6
	}
	rib, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index != index || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		var a netip.Addr
		switch d := rm.Addrs[syscall.RTAX_DST].(type) {
		case *route.Inet4Addr:
			a = netip.AddrFrom4(d.IP)
		case *route.Inet6Addr:
			a = netip.AddrFrom16(d.IP)
		}
		if a == p.Addr() {
			return true
		}
	}
	return false
}

// TestDarwinUtunRoot creates a utun, sets addresses and routes on it,
// changes them and closes it (root only; it touches nothing but its own
// utun).
func TestDarwinUtunRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if c := (&Driver{}).Detect(); !c.TUN {
		t.Fatalf("TUN not detected: %v", c.WhyTUN)
	}
	pd, err := (&Driver{}).OpenTUN(tunx.TunConfig{Name: "tun-a%d", MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	x := pd.(*dev)
	ifi, err := net.InterfaceByName(x.name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = pd.Close()
		if _, err := net.InterfaceByName(x.name); err == nil {
			t.Errorf("%s still exists after Close", x.name)
		}
	}()
	if ifi.MTU != 1400 || ifi.Flags&net.FlagUp == 0 {
		t.Fatalf("interface %+v", ifi)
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
	as, _ := ifi.Addrs()
	var got []string
	for _, a := range as {
		got = append(got, a.String())
	}
	if !slices.Contains(got, a4.String()) || !slices.Contains(got, a6.String()) {
		t.Fatalf("addresses %v", got)
	}
	for _, p := range []netip.Prefix{r4, r6, a4.Masked(), a6.Masked()} {
		if !routedVia(t, p, ifi.Index) {
			t.Fatalf("no route %v via %s", p, x.name)
		}
	}
	if _, err := cf.Configure(2, []netip.Prefix{a4}, nil); err != nil {
		t.Fatal(err)
	}
	if routedVia(t, r4, ifi.Index) || routedVia(t, r6, ifi.Index) || routedVia(t, a6.Masked(), ifi.Index) {
		t.Fatal("removed routes still present")
	}
}
