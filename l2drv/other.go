//go:build !linux

package l2drv

import (
	"net/netip"

	"github.com/djylb/tunx"
)

// Frame mode is Linux only: nothing is announced here.
func detect(_ *Driver) tunx.Caps {
	return tunx.Caps{WhyTAP: []string{"L2 devices are available on Linux only"}}
}

func attachers(_ Config) []tunx.Attacher { return nil }

func openTAP(_ tunx.TapConfig) (tunx.Device, error) {
	return nil, tunx.ErrNoDriver
}

func openUplink(_ Config, _ netip.Prefix) (tunx.Uplink, error) { return nil, tunx.ErrNoDriver }

func sweepMacvlans(_ Config) error { return tunx.ErrNoDriver }
