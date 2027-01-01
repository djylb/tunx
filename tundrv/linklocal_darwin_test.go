package tundrv

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/djylb/tunx"
)

// A tunnel without an IPv6 address of its own still takes IPv6 routes, and
// the one it has is no part of what Configure owns.
func TestIPv6RouteWithoutAddressRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	pd, err := (&Driver{}).OpenTUN(tunx.TunConfig{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pd.Close() }()
	x := pd.(*dev)
	a4, r6 := netip.MustParsePrefix("198.18.77.2/24"), netip.MustParsePrefix("fd7e:4e50:5ad::/64")
	for version := uint64(1); version <= 2; version++ {
		if _, err = x.Configure(version, []netip.Prefix{a4}, tunx.DirectRoutes([]netip.Prefix{r6})); err != nil {
			t.Fatal(err)
		}
	}
	if addrs, _ := x.OwnedRoutes(); len(addrs) != 1 || addrs[0] != a4 {
		t.Fatal(addrs)
	}
	ifi, err := net.InterfaceByIndex(x.Index())
	if err != nil {
		t.Fatal(err)
	}
	list, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var local int
	for _, a := range list {
		if p, e := netip.ParsePrefix(a.String()); e != nil {
			err = errors.Join(err, e)
		} else if p.Addr().IsLinkLocalUnicast() {
			local++
		}
	}
	// The system adds one of its own to the first.
	if err != nil || local == 0 {
		t.Fatal(list, err)
	}
}
