package tundrv

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/djylb/tunx"
)

func privileged(t *testing.T, f func() error) {
	t.Helper()
	if !elevated() {
		t.Skip("needs an elevated process")
	}
	if err := loadWintun(); errors.Is(err, errNoWintun) {
		t.Skip("no wintun.dll embedded, next to the test binary or in System32")
	}
	if err := f(); err != nil {
		t.Fatal(err)
	}
}

func multicastTestName(i int) string { return fmt.Sprintf("tunx-mc%d-%d", os.Getpid(), i) }

func unscopedRoute(*testing.T, *dev, netip.Prefix) bool { return true }

// systemRoutes reads what the system has on x now.
func systemRoutes(x *dev) ([]tunx.Route, error) {
	found, err := x.plat.ops().Inspect()
	return slices.Collect(maps.Keys(found.Routes)), err
}
