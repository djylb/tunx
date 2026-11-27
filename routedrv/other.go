//go:build !linux

package routedrv

import (
	"net/netip"

	"github.com/djylb/tunx"
)

func router(tunx.RouteConfig) (tunx.RouterFunc, error) { return nil, tunx.ErrNoDriver }

func supported() (bool, string) {
	return false, "routing into a device is implemented on Linux only: the program's own connections cannot be kept off the routed ranges here"
}

func guard(tunx.RouteConfig) (tunx.GuardFunc, error) { return nil, tunx.ErrNoDriver }

func claim(tunx.RouteConfig) (func(), Swept, error) { return nil, Swept{}, tunx.ErrNoDriver }

// CanManageLinks reports platform support for managed dummy links.
func CanManageLinks() bool { return false }

// OpenDummy returns ErrNoDriver on platforms without Linux dummy links.
func OpenDummy(string, netip.Prefix) (func() error, error) { return nil, tunx.ErrNoDriver }

// RemoveDummy returns ErrNoDriver on platforms without Linux dummy links.
func RemoveDummy(string) error { return tunx.ErrNoDriver }
