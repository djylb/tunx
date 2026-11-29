//go:build !linux && !freebsd && !openbsd

package tundrv

import (
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

func nativeOffload(_ tun.Device) tunx.Offload { return tunx.Offload{} }
