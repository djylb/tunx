package tundrv

import (
	"maps"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

func privileged(t *testing.T, f func() error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := f(); err != nil {
		t.Fatal(err)
	}
}

func multicastTestName(int) string { return "utun" }

// unscopedRoute reports whether p on x is also for sockets without an interface.
func unscopedRoute(t *testing.T, x *dev, p netip.Prefix) bool {
	t.Helper()
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if rm, ok := m.(*route.RouteMessage); ok && rm.Index == x.plat.index && rm.Flags&unix.RTF_IFSCOPE == 0 && len(rm.Addrs) > unix.RTAX_DST && routePrefix(rm) == p {
			return true
		}
	}
	return false
}

// systemRoutes reads what the system has on x now.
func systemRoutes(x *dev) ([]tunx.Route, error) {
	found, err := bsdOps{p: &x.plat}.Inspect()
	return slices.Collect(maps.Keys(found.Routes)), err
}
