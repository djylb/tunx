//go:build linux

package tundrv

import (
	"net"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

// detect: a TUN needs /dev/net/tun and CAP_NET_ADMIN; each address
// family forwards on its own (never turned on here). L2 devices are the
// L2 driver's (l2drv).
func detect() tunx.Caps {
	var c tunx.Caps
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		c.WhyTUN = append(c.WhyTUN, "no /dev/net/tun: load the tun module or pass the device to the container")
		c.TUNLack = tunx.LackNoDevice
		return c
	}
	if !rtnl.HasCap(rtnl.CapNetAdmin) {
		c.WhyTUN = append(c.WhyTUN, "no CAP_NET_ADMIN: run as root or grant it (setcap cap_net_admin+ep, container --cap-add NET_ADMIN)")
		c.TUNLack = tunx.LackDenied
		return c
	}
	c.TUN = true
	if on, err := hostForwarding(false); err != nil || !on {
		c.NoFwd4 = "IPv4 forwarding is off: enable net.ipv4.ip_forward (and route the pool to this host)"
		c.Fwd4Lack = tunx.LackDisabled
	}
	if on, err := hostForwarding(true); err != nil || !on {
		c.NoFwd6 = "IPv6 forwarding is off: enable net.ipv6.conf.all.forwarding (and route the pool to this host)"
		c.Fwd6Lack = tunx.LackDisabled
	}
	return c
}

// create opens the TUN; the kernel numbers a %d in the name.
func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) { return tun.CreateTUN(c.Name, c.MTU) }

// platform holds what Configure set on the interface.
type platform struct {
	conf  rtnl.IfConfig
	netns os.FileInfo
}

// init brings the interface up (MTU set by CreateTUN).
func (p *platform) init(x *dev, _ tunx.TunConfig) error {
	ifi, err := net.InterfaceByName(x.name)
	if err != nil {
		return err
	}
	p.conf.Index = ifi.Index
	p.netns, _ = os.Stat("/proc/thread-self/ns/net")
	if err := p.conf.Bind(); err != nil {
		return err
	}
	p.conf.PromoteSecondaries(ifi.Name)
	return rtnl.LinkUp(ifi.Index)
}

func (p *platform) close() error {
	defer p.conf.Close()
	return p.conf.ClosePlan(p)
}

func (x *dev) Switch(version uint64, plans ...tunx.Plan) (tunx.Applied, error) {
	return x.plat.conf.Switch(&x.plat, version, plans...)
}

// Configure sets exactly addrs and routes on this interface (and only on
// it).
func (x *dev) Configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	return x.plat.conf.Set(version, addrs, routes)
}

func (x *dev) ReadConfig() ([]netip.Prefix, []tunx.Route, error) {
	return x.plat.conf.ReadConfig()
}

func (p *platform) setMTU(mtu int) error { return p.conf.SetMTU(mtu) }
func (x *dev) MTU() int                  { return x.plat.conf.MTU() }

// ForwardRoute looks up the egress of a packet arriving from this TUN.
func (x *dev) ForwardRoute(src, dst netip.Addr) (int, error) {
	return x.plat.conf.ForwardRoute(src, dst)
}

// CheckLANRoutes verifies the selected explicit LAN and the return TUN.
func (x *dev) CheckLANRoutes(name string, index int, vip, target netip.Addr) error {
	return x.plat.conf.CheckLANRoutes(name, index, vip, target)
}

// Index is the TUN identity in the namespace bound at creation.
func (x *dev) Index() int { return x.plat.conf.Index }

func hostForwarding(ipv6 bool) (bool, error) {
	key := "/proc/sys/net/ipv4/ip_forward"
	if ipv6 {
		key = "/proc/sys/net/ipv6/conf/all/forwarding"
	}
	v, err := rtnl.ReadInt(key)
	return v != 0, err
}

func (*dev) Forwarding(ipv6 bool) (bool, error) { return hostForwarding(ipv6) }

// Forwarding reads the host forwarding setting for the selected family.
func (*Driver) Forwarding(ipv6 bool) (bool, error) { return hostForwarding(ipv6) }

func (x *dev) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) { return x.plat.conf.OwnedRoutes() }

// tun_pi has two zero flag bytes followed by a big-endian EtherType.
const (
	packetIPv4 = 0x0800
	packetIPv6 = 0x86dd
)
