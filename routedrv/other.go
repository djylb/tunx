//go:build !linux

package routedrv

import (
	"net/netip"

	"github.com/djylb/tunx"
)

func router(_ tunx.RouteConfig) (tunx.RouterFunc, error) { return nil, tunx.ErrNoDriver }

func supported() (bool, string) {
	return false, "routing into a device is implemented on Linux only: the program's own connections cannot be kept off the routed ranges here"
}

func guard(_ tunx.RouteConfig) (tunx.GuardFunc, error) { return nil, tunx.ErrNoDriver }

func claim(_ tunx.RouteConfig) (func(), Swept, error) { return nil, Swept{}, tunx.ErrNoDriver }

// CanManageLinks reports platform support for managed dummy links.
func CanManageLinks() bool { return false }

// OpenDummy returns ErrNoDriver on platforms without Linux dummy links.
func OpenDummy(_ string, _ netip.Prefix) (func() error, error) { return nil, tunx.ErrNoDriver }

// RemoveDummy returns ErrNoDriver on platforms without Linux dummy links.
func RemoveDummy(_ string) error { return tunx.ErrNoDriver }
