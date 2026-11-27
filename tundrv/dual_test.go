//go:build darwin || windows

package tundrv

import (
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
)

// configureDualStack shrinks the MTU of an opened device and applies one
// IPv4 and one IPv6 address with a route each, returning them with the
// device's Configurable view.
func configureDualStack(t *testing.T, pd tunx.Device, x *dev) (a4, a6, r4, r6 netip.Prefix, cf tunx.Configurable) {
	t.Helper()
	if err := x.SetMTU(1280); err != nil || x.MTU() != 1280 {
		t.Fatalf("updated MTU %d, err %v", x.MTU(), err)
	}
	a4, a6 = netip.MustParsePrefix("198.18.77.2/24"), netip.MustParsePrefix("fd7e:4e50:5ac::2/64")
	r4, r6 = netip.MustParsePrefix("198.19.77.0/24"), netip.MustParsePrefix("fd7e:4e50:5ad::/64")
	cf = pd.(tunx.Configurable)
	if _, err := cf.Configure(1, []netip.Prefix{a4, a6}, []netip.Prefix{r4, r6}); err != nil {
		t.Fatal(err)
	}
	return a4, a6, r4, r6, cf
}
