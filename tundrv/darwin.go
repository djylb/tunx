//go:build darwin

package tundrv

import (
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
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

func (p *platform) close() error {
	p.policy.Close()
	return p.plan.Close(p)
}

func (x *dev) Switch(version uint64, plans ...tunx.Plan) (tunx.Applied, error) {
	plans = slices.Clone(plans)
	for i, p := range plans {
		if err := ifplan.CheckNoPreferredSource(p.Routes); err != nil {
			return tunx.Applied{}, err
		}
		plans[i].Routes = bsdRoutes(p.Addresses, p.Routes)
	}
	// As on Linux, these are assigned L3 addresses. A tentative
	// address could never pass verification before rollback.
	const noDAD = 0x0020 // IN6_IFF_NODAD
	return x.plat.plan.Switch(bsdOps{p: &x.plat, addrFlags: noDAD}, &x.plat, version, plans...)
}

func (x *dev) Configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	return x.plat.configure(version, addrs, routes)
}
