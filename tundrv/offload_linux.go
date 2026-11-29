package tundrv

import (
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

func nativeOffload(d tun.Device) tunx.Offload {
	if d.BatchSize() <= 1 {
		return tunx.Offload{}
	}
	// The native adapter only selects batching after enabling TCP
	// offload. Repeat its optional UDP feature negotiation on the same
	// descriptor during open to obtain the result for this device.
	o := tunx.Offload{TSO: true, GRO: true}
	if f := d.File(); f != nil {
		if raw, err := f.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				const features = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6 | unix.TUN_F_USO4 | unix.TUN_F_USO6
				o.USO = unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, features) == nil
			})
		}
	}
	return o
}
