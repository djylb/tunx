package tundrv

import (
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func privileged(t *testing.T, f func() error) {
	t.Helper()
	testkit.InNetns(t, f)
}

func multicastTestName(int) string { return "tun%d" }

func unscopedRoute(*testing.T, *dev, netip.Prefix) bool { return true }

// systemRoutes reads what the system has on x now.
func systemRoutes(x *dev) ([]tunx.Route, error) {
	_, routes, err := x.ReadConfig()
	return routes, err
}
