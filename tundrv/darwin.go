//go:build darwin

package tundrv

import (
	"net/netip"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

// create opens a utun: macOS names it (utunN), the program prefix cannot
// be kept.
func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) { return tun.CreateTUN("utun", c.MTU) }

func (p *platform) setMTU(mtu int) error {
	fd, err := sock(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	req := unix.IfreqMTU{MTU: int32(mtu)}
	copy(req.Name[:], p.name)
	return unix.IoctlSetIfreqMTU(fd, &req)
}

func (*platform) close() {}

func (x *dev) Configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	return x.plat.configure(version, addrs, routes)
}
