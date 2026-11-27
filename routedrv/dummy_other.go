//go:build !linux

package routedrv

import (
	"net/netip"

	"github.com/djylb/tunx"
)

// CanManageLinks reports platform support for managed dummy links.
func CanManageLinks() bool { return false }

// OpenDummy returns ErrNoDriver on platforms without Linux dummy links.
func OpenDummy(_ string, _ netip.Prefix) (func() error, error) { return nil, tunx.ErrNoDriver }

// RemoveDummy returns ErrNoDriver on platforms without Linux dummy links.
func RemoveDummy(_ string) error { return tunx.ErrNoDriver }
