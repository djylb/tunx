//go:build darwin || freebsd || openbsd

package tundrv

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
	"github.com/djylb/tunx/internal/routepolicy"
)

// Native interface creation needs root. Each address family forwards independently.
func detect() tunx.Caps {
	var c tunx.Caps
	if os.Geteuid() != 0 {
		c.WhyTUN = append(c.WhyTUN, "not root: run with root privileges")
		c.TUNLack = tunx.LackDenied
		return c
	}
	c.TUN = true
	if on, err := hostForwarding(false); err != nil || !on {
		c.NoFwd4 = "IPv4 forwarding is off: enable net.inet.ip.forwarding (sysctl -w net.inet.ip.forwarding=1) and route the pool to this host"
		c.Fwd4Lack = tunx.LackDisabled
	}
	if on, err := hostForwarding(true); err != nil || !on {
		c.NoFwd6 = "IPv6 forwarding is off: enable net.inet6.ip6.forwarding (sysctl -w net.inet6.ip6.forwarding=1) and route the pool to this host"
		c.Fwd6Lack = tunx.LackDisabled
	}
	return c
}

// platform is what Configure set on the interface.
type platform struct {
	index  int
	name   string
	plan   ifplan.State
	policy routepolicy.Device
	seq    atomic.Int32          // numbers the routing messages
	scoped map[netip.Prefix]bool // groups routed for sockets of the interface only
}

// init records the interface identity and brings the link up.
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
	if err := ioctl(fd, unix.SIOCSIFFLAGS, &ifr); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		p.policy.Open(uint64(p.index))
		if ifi.MTU >= minMTU6 {
			return p.enableIPv6()
		}
	}
	return nil
}

const (
	// noDAD is for assigned L3 addresses. A tentative address could never pass
	// verification before rollback.
	noDAD   = 0x0020 // IN6_IFF_NODAD
	minMTU6 = 1280
)

// enableIPv6 gives the interface a link-local address. Without any IPv6
// address macOS refuses every IPv6 route over it, also those of a policy that
// only keeps IPv6 from taking another way.
// The first address makes macOS add one derived from a hardware address too.
func (p *platform) enableIPv6() error {
	ip := [16]byte{0: 0xfe, 1: 0x80}
	_, _ = rand.Read(ip[8:])
	ip[8] &^= 2 // not derived from a hardware address
	if err := (bsdOps{p: p, addrFlags: noDAD}).AddAddr(netip.PrefixFrom(netip.AddrFrom16(ip), 64)); err != nil {
		return fmt.Errorf("tunx: link-local address: %w", err)
	}
	return nil
}

// configure applies the versioned address and route plan to this interface.
func (p *platform) configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	if err := ifplan.CheckNoPreferredSource(routes); err != nil {
		return tunx.Applied{}, err
	}
	return p.plan.Set(bsdOps{p: p}, version, addrs, bsdRoutes(addrs, routes))
}

func bsdRoutes(addrs []netip.Prefix, routes []tunx.Route) []tunx.Route {
	// Adding an IPv6 alias installs its connected prefix in the kernel.
	// Point-to-point IPv4 addresses need an explicit network route.
	var onLink []netip.Prefix
	for _, a := range addrs {
		if a.Addr().Is4() {
			onLink = append(onLink, a)
		}
	}
	return ifplan.OnLink(onLink, routes)
}

// bsdOps are the ifplan operations on one TUN.
type bsdOps struct {
	p         *platform
	addrFlags int32
}

// Inspect reads the interface by index. The IPv6 ioctl returns flags from
// SIOCGIFAFLAG_IN6 in the same union in which the caller passed sockaddr_in6.
func (o bsdOps) Inspect() (ifplan.Observed, error) {
	ifi, err := net.InterfaceByIndex(o.p.index)
	if err != nil {
		return ifplan.Observed{}, err
	}
	if ifi.Name != o.p.name {
		return ifplan.Observed{}, net.ErrClosed
	}
	if err = o.unscope(); err != nil {
		return ifplan.Observed{}, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ifplan.Observed{}, err
	}
	fd, sockErr := sock(unix.AF_INET6, unix.SOCK_DGRAM)
	if sockErr == nil {
		defer func() { _ = unix.Close(fd) }()
	}
	out := ifplan.Observed{Addresses: map[netip.Prefix]bool{}, Routes: map[tunx.Route]bool{}}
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
			if sockErr != nil {
				return ifplan.Observed{}, sockErr
			}
			if err = ioctl(fd, siocGIFAFLAGIn6, &req); err != nil {
				return ifplan.Observed{}, err
			}
			// IN6_IFF_TENTATIVE, DUPLICATED, DETACHED, DEPRECATED or OPTIMISTIC.
			ready = binary.NativeEndian.Uint32(req.data[:])&0x021e == 0
		}
		out.Addresses[p] = ready
	}
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return ifplan.Observed{}, err
	}
	msgs, err := parseOwnedRoutes(rib)
	if err != nil {
		return ifplan.Observed{}, err
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index != o.p.index || rm.Flags&(unix.RTF_UP|unix.RTF_STATIC|unix.RTF_GATEWAY) != (unix.RTF_UP|unix.RTF_STATIC) || len(rm.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		if !directGateway(rm, o.p.index) {
			continue
		}
		if prefix := routePrefix(rm); prefix.IsValid() {
			out.Routes[tunx.Route{Dst: prefix}] = true
		}
	}
	return out, nil
}

func routePrefix(rm *route.RouteMessage) netip.Prefix {
	dst := routeIP(rm.Addrs[unix.RTAX_DST])
	if !dst.IsValid() {
		return netip.Prefix{}
	}
	bits := 0
	if rm.Flags&unix.RTF_HOST != 0 {
		bits = dst.BitLen()
	} else if len(rm.Addrs) > unix.RTAX_NETMASK && rm.Addrs[unix.RTAX_NETMASK] != nil {
		b, n := net.IPMask(routeIP(rm.Addrs[unix.RTAX_NETMASK]).AsSlice()).Size()
		if n != dst.BitLen() {
			return netip.Prefix{}
		}
		bits = b
	}
	return netip.PrefixFrom(dst, bits).Masked()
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

const (
	packetIPv4 = unix.AF_INET
	packetIPv6 = unix.AF_INET6
)

// Values of <netinet6/in6_var.h> that x/sys does not carry.
const (
	siocGIFAFLAGIn6     = 0xc1206949 // _IOWR('i', 73, struct in6_ifreq)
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
	flags  int32           // ifra_flags
	_      lifetimeSeconds // ifra_lifetime.ia6t_expire
	_      lifetimeSeconds // ifra_lifetime.ia6t_preferred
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

func (o bsdOps) addrIoctl(a netip.Prefix, add bool) error {
	addr := a.Addr()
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
		// Where a peer is required, use the local address as the peer.
		if runtime.GOOS != "openbsd" {
			r.dst = sa4(addr)
		}
		r.mask = sa4(mask(a))
		return addIPv4(fd, &r)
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
	r := in6Aliasreq{flags: o.addrFlags, addr: sa6(addr), mask: sa6(mask(a)), vltime: nd6InfiniteLifetime, pltime: nd6InfiniteLifetime}
	copy(r.name[:], o.p.name)
	return addIPv6(fd, &r)
}

func (o bsdOps) AddAddr(a netip.Prefix) error {
	return o.addrIoctl(a, true)
}

func (o bsdOps) DelAddr(a netip.Prefix) error { return o.addrIoctl(a, false) }

// AddRoute adds r as an interface route on the interface; a route of the same
// prefix anywhere is EEXIST (never replaced). A multicast group that another
// interface has is added for sockets of this interface only, where the system
// has such routes.
func (o bsdOps) AddRoute(route tunx.Route) error {
	r := route.Dst
	if scopedRoute == 0 || !r.Addr().IsMulticast() {
		return o.route(unix.RTM_ADD, r, 0)
	}
	taken, err := o.groupsElsewhere()
	if err != nil {
		return err
	}
	if !taken[r] {
		delete(o.p.scoped, r)
		return o.route(unix.RTM_ADD, r, 0)
	}
	if err = o.route(unix.RTM_ADD, r, scopedRoute); err != nil {
		return err
	}
	if o.p.scoped == nil {
		o.p.scoped = map[netip.Prefix]bool{}
	}
	o.p.scoped[r] = true
	return nil
}

func (o bsdOps) DelRoute(route tunx.Route) error {
	r := route.Dst
	if !o.p.scoped[r] {
		return o.route(unix.RTM_DELETE, r, 0)
	}
	err := o.route(unix.RTM_DELETE, r, scopedRoute)
	if err == nil {
		delete(o.p.scoped, r)
	}
	return err
}

// unscope makes the scoped routes general ones as soon as no other interface
// has those.
func (o bsdOps) unscope() error {
	if len(o.p.scoped) == 0 {
		return nil
	}
	taken, err := o.groupsElsewhere()
	if err != nil {
		return err
	}
	for r := range o.p.scoped {
		if !taken[r] && o.route(unix.RTM_ADD, r, 0) == nil {
			_ = o.route(unix.RTM_DELETE, r, scopedRoute)
			delete(o.p.scoped, r)
		}
	}
	return nil
}

// groupsElsewhere returns the multicast groups with a general route on another
// interface. Adding one again is no reliable question: for IPv6 macOS then
// replaces a route without a gateway.
func (o bsdOps) groupsElsewhere() (map[netip.Prefix]bool, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := parseOwnedRoutes(rib)
	if err != nil {
		return nil, err
	}
	out := map[netip.Prefix]bool{}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		// Those the kernel makes for its own use are not static.
		if !ok || rm.Index == o.p.index || rm.Flags&unix.RTF_STATIC == 0 || rm.Flags&scopedRoute != 0 || len(rm.Addrs) <= unix.RTAX_DST {
			continue
		}
		if p := routePrefix(rm); p.IsValid() && p.Addr().IsMulticast() {
			out[p] = true
		}
	}
	return out, nil
}

func (o bsdOps) route(typ int, r netip.Prefix, flags int) error {
	dst, m := r.Masked().Addr(), mask(r)
	var addrs [unix.RTAX_MAX]route.Addr
	if dst.Is4() {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: dst.As4()}, &route.Inet4Addr{IP: m.As4()}
	} else {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: dst.As16()}, &route.Inet6Addr{IP: m.As16()}
	}
	setRouteInterface(&addrs, o.p, dst)
	msg := route.RouteMessage{Version: unix.RTM_VERSION, Type: typ, Flags: unix.RTF_UP | unix.RTF_STATIC | flags,
		Index: o.p.index, ID: uintptr(os.Getpid()), Seq: int(o.p.seq.Add(1)), Addrs: addrs[:]}
	if r.Bits() == r.Addr().BitLen() {
		msg.Flags |= unix.RTF_HOST
	}
	b, err := marshalRoute(&msg, r)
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

func (x *dev) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) {
	addrs, routes := x.plat.plan.Owned()
	return addrs, x.plat.policy.Merge(routes)
}
