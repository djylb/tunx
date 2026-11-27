//go:build linux

package l2drv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

// neighborFilter accepts ARP and ICMPv6 neighbour solicitations (untagged
// IPv6 without extension headers, as ND is sent): the uplink port reads
// nothing else of the uplink's traffic.
var neighborFilter = []unix.SockFilter{
	{Code: 0x28, K: 12},                   // ldh [12]
	{Code: 0x15, Jt: 5, Jf: 0, K: 0x0806}, // ARP → accept
	{Code: 0x15, Jt: 0, Jf: 5, K: 0x86dd}, // not IPv6 → drop
	{Code: 0x30, K: 20},                   // ldb [20] next header
	{Code: 0x15, Jt: 0, Jf: 3, K: 58},     // not ICMPv6 → drop
	{Code: 0x30, K: 54},                   // ldb [54] type
	{Code: 0x15, Jt: 0, Jf: 1, K: 135},    // not NS → drop
	{Code: 0x06, K: 0xffff},               // accept
	{Code: 0x06, K: 0},                    // drop
}

func checkOnLink(ifi *net.Interface, pool netip.Prefix) error {
	if !ethernetLAN(ifi) {
		return fmt.Errorf("%w: %s is not an active Ethernet LAN", tunx.ErrProxyOffLink, ifi.Name)
	}
	ok, err := rtnl.PreferredPoolOnLink(ifi.Index, pool)
	if err != nil || ok {
		return err
	}
	return fmt.Errorf("%w: %s is not on link on %s", tunx.ErrProxyOffLink, pool, ifi.Name)
}

type proxyPort struct {
	*rawPort
	pool netip.Prefix
}

func (p *proxyPort) Index() int { return p.ifi.Index }

func (p *proxyPort) Check() error {
	current, err := net.InterfaceByName(p.ifi.Name)
	if err != nil {
		return err
	}
	if !sameLAN(p.ifi, current) {
		return fmt.Errorf("tunx: proxy LAN %s was replaced", p.ifi.Name)
	}
	return checkOnLink(current, p.pool)
}

// openUplink takes an ARP/NS-only socket on the configured interface in
// the current network namespace, then verifies its identity after binding.
func openUplink(c Config, pool netip.Prefix) (tunx.Uplink, error) {
	name := c.proxyLAN()
	if name == "" {
		return nil, errors.New("tunx: select an explicit Ethernet interface for the proxy LAN")
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if err = checkOnLink(ifi, pool); err != nil {
		return nil, err
	}
	raw, err := newRawPort(ifi, proxyLANPort)
	if err != nil {
		return nil, err
	}
	p := &proxyPort{rawPort: raw, pool: pool}
	var sockErr error
	err = p.rc.Control(func(fd uintptr) {
		prog := unix.SockFprog{Len: uint16(len(neighborFilter)), Filter: &neighborFilter[0]}
		sockErr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	})
	if err = errors.Join(err, sockErr, p.Check()); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}
