// Package tundrv opens layer 3 packet devices and configures addresses,
// routes and MTUs on Linux, macOS, FreeBSD, OpenBSD and Windows.
//
// Creating a device needs /dev/net/tun and CAP_NET_ADMIN on Linux, root on
// macOS, FreeBSD and OpenBSD, and an elevated process on Windows;
// [Driver.Detect] says what is missing. macOS names each interface itself.
// FreeBSD and OpenBSD take tunN for a certain unit and tun%d for a free one.
// Closing a device removes its interface.
//
// Windows also needs wintun.dll, next to the executable or in System32. To
// put the signed file into the program, run scripts/fetch-wintun.sh in a
// writable checkout before the build; it checks the checksums. Ship
// tundrv/wintun/LICENSE-wintun.txt with it.
//
// Devices from [Driver.OpenTUN] implement tunx.Configurable and, on Linux,
// macOS and Windows, tunx.Switcher. DNS servers of a plan go to
// systemd-resolved on Linux, which has to run in the network namespace of
// the device, to a supplemental resolver in the dynamic store on macOS, and
// to the adapter on Windows 10 build 19041 or later. Plans without servers
// need none of that. On Linux a device turns on the promotion of secondary
// IPv4 addresses, so that addresses of one subnet can change.
package tundrv

import (
	"errors"
	"sync"

	"github.com/djylb/tunx"
)

// Driver is the TUN driver. The zero value is ready.
type Driver struct {
	// GUIDNamespace scopes Windows adapter identities. Set it before the first open.
	GUIDNamespace string
	// mu serialises creating interfaces: where the driver numbers names
	// itself (Windows), two opens must not pick the same one.
	mu sync.Mutex
}

var _ tunx.Driver = (*Driver)(nil)

// Name is "tun".
func (*Driver) Name() string { return "tun" }

// Detect reports what this host allows (platform file): TUN devices, and
// per address family whether the host forwards.
func (*Driver) Detect() tunx.Caps { return detect() }

// OpenTUN creates the interface c.Name (a %d in it is numbered; darwin
// names every utun itself) with MTU c.MTU.
func (dr *Driver) OpenTUN(c tunx.TunConfig) (tunx.Device, error) {
	if err := validateMTU(c.MTU); err != nil {
		return nil, err
	}
	dr.mu.Lock()
	defer dr.mu.Unlock()
	return dr.open(c)
}

func validateMTU(mtu int) error {
	if mtu < 576 || mtu > 65535 {
		return errors.New("tunx: TUN MTU must be in [576, 65535]")
	}
	return nil
}
