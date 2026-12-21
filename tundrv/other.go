//go:build !linux && !darwin && !windows && !freebsd && !openbsd

package tundrv

import (
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

// detect reports the absence of interface configuration on this platform.
func detect() tunx.Caps {
	return tunx.Caps{WhyTUN: []string{"TUN devices are not supported on this system"}, TUNLack: tunx.LackUnsupported}
}

func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) { return tun.CreateTUN(c.Name, c.MTU) }

type platform struct{}

func (*platform) init(*dev, tunx.TunConfig) error { return nil }

func (*platform) close() error { return nil }

func (*platform) setMTU(int) error { return tunx.ErrNoDriver }
