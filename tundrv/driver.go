// Package tundrv opens layer 3 packet devices and configures addresses,
// routes and MTUs on Linux, macOS, FreeBSD, OpenBSD and Windows.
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
