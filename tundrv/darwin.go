//go:build darwin

package tundrv

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

// detect: a utun needs root; each address family forwards on its own
// (net.inet.ip.forwarding, net.inet6.ip6.forwarding; never turned on
// here).
func detect() tunx.Caps {
	var c tunx.Caps
	if os.Geteuid() != 0 {
		c.WhyTUN = append(c.WhyTUN, "not root: run with root privileges")
		return c
	}
	c.TUN = true
	if on, err := hostForwarding(false); err != nil || !on {
		c.NoFwd4 = "IPv4 forwarding is off: enable net.inet.ip.forwarding (sysctl -w net.inet.ip.forwarding=1) and route the pool to this host"
	}
	if on, err := hostForwarding(true); err != nil || !on {
		c.NoFwd6 = "IPv6 forwarding is off: enable net.inet6.ip6.forwarding (sysctl -w net.inet6.ip6.forwarding=1) and route the pool to this host"
	}
	return c
}

// create opens a utun: macOS names it (utunN), the program prefix cannot
// be kept.
func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) { return tun.CreateTUN("utun", c.MTU) }

// platform is what Configure set on the utun.
type platform struct {
	index int
	name  string
	plan  ifplan.State
	seq   atomic.Int32 // numbers the routing messages
}

// init brings the interface up (the MTU is set by CreateTUN).
func (p *platform) init(x *dev, _ tunx.TunConfig) error {
	ifi, err := net.InterfaceByName(x.name)
	if err != nil {
		return err
	}
	p.index, p.name = ifi.Index, x.name
	fd, err := sock(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var ifr ifreqFlags
	copy(ifr.name[:], x.name)
	if err := ioctl(fd, unix.SIOCGIFFLAGS, &ifr); err != nil {
		return err
	}
	ifr.flags |= unix.IFF_UP
	return ioctl(fd, unix.SIOCSIFFLAGS, &ifr)
}

// close: the system removes the utun's addresses and routes with it.
func (p *platform) close() {}

// Configure sets exactly addrs and routes on this utun. A point-to-point utun derives no route from an address's
// prefix, so that on-link route is added like any other (ifplan.OnLink).
func (x *dev) Configure(version uint64, addrs, routes []netip.Prefix) (tunx.Applied, error) {
	return x.plat.plan.Set(darwinOps{p: &x.plat}, version, addrs, ifplan.OnLink(addrs, routes))
}

// darwinOps are the ifplan operations on one utun.
type darwinOps struct{ p *platform }

// Inspect reads the utun by index. XNU returns IPv6 address flags from
// SIOCGIFAFLAG_IN6 in the same union in which the caller passed sockaddr_in6.
func (o darwinOps) Inspect() (ifplan.Observed, error) {
	ifi, err := net.InterfaceByIndex(o.p.index)
	if err != nil {
		return ifplan.Observed{}, err
	}
	if ifi.Name != o.p.name {
		return ifplan.Observed{}, net.ErrClosed
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ifplan.Observed{}, err
	}
	fd, sockErr := sock(unix.AF_INET6, unix.SOCK_DGRAM)
	if sockErr == nil {
		defer func() { _ = unix.Close(fd) }()
	}
	out := ifplan.Observed{Addresses: map[netip.Prefix]bool{}, Routes: map[netip.Prefix]bool{}}
	for _, a := range addrs {
		p, parseErr := netip.ParsePrefix(a.String())
		if parseErr != nil {
			return ifplan.Observed{}, parseErr
		}
		ready := true
		if p.Addr().Is6() {
			var req struct {
				name [unix.IFNAMSIZ]byte
				data [272]byte
			}
			copy(req.name[:], ifi.Name)
			req.data[0], req.data[1] = unix.SizeofSockaddrInet6, unix.AF_INET6
			copy(req.data[8:], p.Addr().AsSlice())
			if p.Addr().IsLinkLocalUnicast() {
				binary.NativeEndian.PutUint32(req.data[24:28], uint32(ifi.Index))
			}
			// IN6_IFF_TENTATIVE, DUPLICATED, DETACHED, DEPRECATED or OPTIMISTIC.
			ready = sockErr == nil && ioctl(fd, siocGIFAFLAGIn6, &req) == nil && binary.NativeEndian.Uint32(req.data[:])&0x021e == 0
		}
		out.Addresses[p] = ready
	}
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return ifplan.Observed{}, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return ifplan.Observed{}, err
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index != o.p.index || rm.Flags&(unix.RTF_UP|unix.RTF_STATIC|unix.RTF_GATEWAY) != (unix.RTF_UP|unix.RTF_STATIC) || len(rm.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		gw, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok || gw.Index != o.p.index {
			continue
		}
		dst := routeIP(rm.Addrs[unix.RTAX_DST])
		if !dst.IsValid() {
			continue
		}
		bits := 0
		if rm.Flags&unix.RTF_HOST != 0 {
			bits = dst.BitLen()
		} else if len(rm.Addrs) > unix.RTAX_NETMASK && rm.Addrs[unix.RTAX_NETMASK] != nil {
			b, n := net.IPMask(routeIP(rm.Addrs[unix.RTAX_NETMASK]).AsSlice()).Size()
			if n != dst.BitLen() {
				continue
			}
			bits = b
		}
		out.Routes[netip.PrefixFrom(dst, bits)] = true
	}
	return out, nil
}

func routeIP(a route.Addr) netip.Addr {
	switch ip := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(ip.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(ip.IP)
	}
	return netip.Addr{}
}

// Values of <netinet6/in6_var.h> that x/sys does not carry.
const (
	siocGIFAFLAGIn6     = 0xc1206949 // _IOWR('i', 73, struct in6_ifreq)
	siocAIFADDRIn6      = 0x8080691a // _IOW('i', 26, struct in6_aliasreq)
	siocDIFADDRIn6      = 0x81206919 // _IOW('i', 25, struct in6_ifreq)
	nd6InfiniteLifetime = 0xffffffff
)

type ifreqFlags struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	_     [14]byte
}

// ifaliasreq is struct ifaliasreq (SIOCAIFADDR) and, with dst and mask
// unused, struct ifreq for SIOCDIFADDR.
type ifaliasreq struct {
	name [unix.IFNAMSIZ]byte
	addr unix.RawSockaddrInet4
	dst  unix.RawSockaddrInet4
	mask unix.RawSockaddrInet4
}

// in6Aliasreq is struct in6_aliasreq.
type in6Aliasreq struct {
	name   [unix.IFNAMSIZ]byte
	addr   unix.RawSockaddrInet6
	_      unix.RawSockaddrInet6 // ifra_dstaddr: unused (no peer address)
	mask   unix.RawSockaddrInet6
	_      int32 // ifra_flags
	_      int64 // ifra_lifetime.ia6t_expire
	_      int64 // ifra_lifetime.ia6t_preferred
	vltime uint32
	pltime uint32
}

// in6Ifreq is struct in6_ifreq with the sockaddr of SIOCDIFADDR_IN6.
type in6Ifreq struct {
	name [unix.IFNAMSIZ]byte
	addr unix.RawSockaddrInet6
	_    [272 - unix.SizeofSockaddrInet6]byte
}

func sa4(a netip.Addr) unix.RawSockaddrInet4 {
	return unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: a.As4()}
}

func sa6(a netip.Addr) unix.RawSockaddrInet6 {
	return unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: a.As16()}
}

// mask is the netmask address of p's length.
func mask(p netip.Prefix) netip.Addr {
	b := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		b[i/8] |= 0x80 >> (i % 8)
	}
	m, _ := netip.AddrFromSlice(b)
	return m
}

func (o darwinOps) addrIoctl(a netip.Prefix, add bool) error {
	addr := a.Addr().Unmap()
	if addr.Is4() {
		fd, err := sock(unix.AF_INET, unix.SOCK_DGRAM)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		r := ifaliasreq{addr: sa4(addr)}
		copy(r.name[:], o.p.name)
		if !add {
			return ioctl(fd, unix.SIOCDIFADDR, &r)
		}
		// A point-to-point utun wants a destination: the address itself
		// (no peer address exists; the routes say where packets go).
		r.dst, r.mask = sa4(addr), sa4(mask(a))
		return ioctl(fd, unix.SIOCAIFADDR, &r)
	}
	fd, err := sock(unix.AF_INET6, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if !add {
		r := in6Ifreq{addr: sa6(addr)}
		copy(r.name[:], o.p.name)
		return ioctl(fd, siocDIFADDRIn6, &r)
	}
	r := in6Aliasreq{addr: sa6(addr), mask: sa6(mask(a)), vltime: nd6InfiniteLifetime, pltime: nd6InfiniteLifetime}
	copy(r.name[:], o.p.name)
	return ioctl(fd, siocAIFADDRIn6, &r)
}

func (o darwinOps) AddAddr(a netip.Prefix) error {
	return o.addrIoctl(a, true)
}

func (o darwinOps) DelAddr(a netip.Prefix) error { return o.addrIoctl(a, false) }

// AddRoute adds r as an interface route on the utun; a route of the same
// prefix anywhere is EEXIST (never replaced).
func (o darwinOps) AddRoute(r netip.Prefix) error { return o.route(unix.RTM_ADD, r) }

func (o darwinOps) DelRoute(r netip.Prefix) error { return o.route(unix.RTM_DELETE, r) }

func (o darwinOps) route(typ int, r netip.Prefix) error {
	dst, m := r.Masked().Addr().Unmap(), mask(r)
	var addrs [unix.RTAX_MAX]route.Addr
	if dst.Is4() {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: dst.As4()}, &route.Inet4Addr{IP: m.As4()}
	} else {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: dst.As16()}, &route.Inet6Addr{IP: m.As16()}
	}
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: o.p.index, Name: o.p.name}
	msg := route.RouteMessage{Version: unix.RTM_VERSION, Type: typ, Flags: unix.RTF_UP | unix.RTF_STATIC,
		Index: o.p.index, ID: uintptr(os.Getpid()), Seq: int(o.p.seq.Add(1)), Addrs: addrs[:]}
	if r.Bits() == r.Addr().BitLen() {
		msg.Flags |= unix.RTF_HOST
	}
	b, err := msg.Marshal()
	if err != nil {
		return err
	}
	fd, err := sock(unix.AF_ROUTE, unix.SOCK_RAW)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	_, err = unix.Write(fd, b)
	return err
}

// sock is a close-on-exec socket.
func sock(family, typ int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(family, typ, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

// ioctl issues request req on fd with the C struct arg (one of the ifreq
// forms of this file) as its argument.
func ioctl[T any](fd int, req uint, arg *T) error {
	//nolint:gosec // G103: the pointer is converted inside the Syscall argument list, the only form the unsafe rules allow for a syscall
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(arg))); e != 0 {
		return e
	}
	return nil
}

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

func hostForwarding(ipv6 bool) (bool, error) {
	key := "net.inet.ip.forwarding"
	if ipv6 {
		key = "net.inet6.ip6.forwarding"
	}
	v, err := unix.SysctlUint32(key)
	return v != 0, err
}

func (*dev) Forwarding(ipv6 bool) (bool, error) { return hostForwarding(ipv6) }

// Forwarding reads the host forwarding setting for the selected family.
func (*Driver) Forwarding(ipv6 bool) (bool, error) { return hostForwarding(ipv6) }

func (x *dev) Index() int { return x.plat.index }

func (x *dev) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) { return x.plat.plan.Owned() }
