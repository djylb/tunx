//go:build linux

package rtnl

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// PreferredPoolOnLink verifies that the interface has a usable address
// whose on-link prefix contains the whole pool.
func PreferredPoolOnLink(index int, pool netip.Prefix) (bool, error) {
	fd, err := socket()
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	addrs, err := inspectAddrs(fd, index)
	if err != nil {
		return false, err
	}
	for addr, ready := range addrs {
		if ready && addr.Bits() <= pool.Bits() && addr.Contains(pool.Addr()) {
			return true, nil
		}
	}
	return false, nil
}

// ForwardRoute asks the kernel how an unmarked packet arriving on the
// bound TUN would be forwarded. This read-only lookup honors policy rules.
func (c *IfConfig) ForwardRoute(src, dst netip.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	route, err := forwardRoute(c.fd, c.Index, src, dst)
	return route.oif, err
}

// CheckLANRoutes queries the FIB in the namespace of the bound TUN.
// The IIF and source in both lookups matter for forwarded traffic and
// for policy routing on multihomed gateways.
func (c *IfConfig) CheckLANRoutes(name string, index int, vip, target netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return net.ErrClosed
	}
	if index <= 0 || index == c.Index {
		return errors.New("tunx: invalid forwarding interface")
	}
	var ifr unix.Ifreq
	ifr.SetUint32(uint32(index))
	if err := unix.IoctlIfreq(c.fd, unix.SIOCGIFNAME, &ifr); err != nil {
		return err
	}
	if ifr.Name() != name {
		return errors.New("tunx: forwarding interface replaced")
	}
	out, err := forwardRoute(c.fd, c.Index, vip, target)
	if err != nil {
		return err
	}
	if out.oif != index || out.gateway.IsValid() {
		return errors.New("tunx: forward route does not select the LAN")
	}
	back, err := forwardRoute(c.fd, index, target, vip)
	if err != nil {
		return err
	}
	if back.oif != c.Index || back.gateway.IsValid() {
		return errors.New("tunx: return route does not select the TUN")
	}
	return nil
}

func forwardRoute(fd, ingress int, src, dst netip.Addr) (routeEntry, error) {
	if !src.IsValid() || src.BitLen() != dst.BitLen() {
		return routeEntry{}, errors.New("tunx: invalid forwarding lookup")
	}
	if fd <= 0 {
		return routeEntry{}, net.ErrClosed
	}
	m := unix.RtMsg{Family: family(src), Src_len: uint8(src.BitLen()), Dst_len: uint8(dst.BitLen())}
	attrs := attr(nil, unix.RTA_SRC, src.AsSlice())
	attrs = attr(attrs, unix.RTA_DST, dst.AsSlice())
	attrs = attrU32(attrs, unix.RTA_IIF, uint32(ingress))
	if err := sendRequest(fd, unix.RTM_GETROUTE, 0, msgBytes(&m), attrs); err != nil {
		return routeEntry{}, err
	}
	buf := make([]byte, 65536)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return routeEntry{}, err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return routeEntry{}, err
	}
	for _, nm := range msgs {
		switch nm.Header.Type {
		case unix.NLMSG_ERROR:
			if len(nm.Data) >= 4 {
				if code := int32(ne.Uint32(nm.Data)); code != 0 {
					return routeEntry{}, unix.Errno(-code)
				}
			}
		case unix.RTM_NEWROUTE:
			if e, ok := parseRoute(nm.Data); ok && e.typ == unix.RTN_UNICAST && e.oif > 0 {
				return e, nil
			}
		}
	}
	return routeEntry{}, errors.New("tunx: no unicast forwarding route")
}
