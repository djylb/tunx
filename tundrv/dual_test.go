//go:build darwin || windows || freebsd || openbsd

package tundrv

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
)

// configureDualStack shrinks the MTU of an opened device and applies one
// IPv4 and one IPv6 address with a route each, returning them with the
// device's Configurable view.
func configureDualStack(t *testing.T, pd tunx.Device, x *dev, waitForChange func() error) (a4, a6, r4, r6 netip.Prefix, cf tunx.Configurable) {
	t.Helper()
	if err := x.SetMTU(1280); err != nil || x.MTU() != 1280 {
		t.Fatalf("updated MTU %d, err %v", x.MTU(), err)
	}
	a4, a6 = netip.MustParsePrefix("198.18.77.2/24"), netip.MustParsePrefix("fd7e:4e50:5ac::2/64")
	r4, r6 = netip.MustParsePrefix("198.19.77.0/24"), netip.MustParsePrefix("fd7e:4e50:5ad::/64")
	cf = pd.(tunx.Configurable)
	if got, err := cf.Configure(2, []netip.Prefix{a4}, []tunx.Route{{Dst: r4, Src: a4.Addr()}}); !errors.Is(err, errors.ErrUnsupported) || got != (tunx.Applied{}) {
		t.Fatalf("preferred source on unsupported platform: %+v, %v", got, err)
	}
	for {
		got, err := cf.Configure(1, []netip.Prefix{a4, a6}, tunx.DirectRoutes([]netip.Prefix{r4, r6}))
		if err == nil {
			if got != (tunx.Applied{V4: 1, V6: 1}) {
				t.Fatalf("applied versions %+v", got)
			}
			break
		}
		if waitForChange == nil || got != (tunx.Applied{V4: 1}) {
			t.Fatal(err)
		}
		if waitErr := waitForChange(); waitErr != nil {
			t.Fatalf("waiting for IPv6 readiness: %v (configure: %v)", waitErr, err)
		}
	}
	return a4, a6, r4, r6, cf
}
