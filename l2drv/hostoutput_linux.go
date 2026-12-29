//go:build linux

package l2drv

import (
	"bytes"
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
	"github.com/djylb/tunx/pkt"
)

// The ordinary TAP or macvlan port cannot prove local origin. Observe
// PACKET_OUTGOING on the explicitly authorized LAN separately. A MAC or
// link-local IP alone could be presented by another host on that LAN.
func (b *bridge) OpenHostOutput() (tunx.HostOutput, error) {
	name := b.LANInterface()
	if name == "" {
		return nil, errors.New("tunx: no host interface for this VLAN")
	}
	return openHostOutput(b.c, tunx.AttachBridge, name)
}

func (m *macvlan) OpenHostOutput() (tunx.HostOutput, error) {
	return openHostOutput(m.c, tunx.AttachMACVLAN, m.c.Parent)
}

func openHostOutput(c Config, kind tunx.Attach, name string) (tunx.HostOutput, error) {
	if c.Kind != kind || name == "" {
		return nil, errors.New("tunx: host LAN services require an explicit attachment and interface")
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if !ethernetLAN(ifi) {
		return nil, errors.New("tunx: host LAN services require an Ethernet LAN")
	}
	p, err := newRawPort(ifi, hostLANPort)
	if err != nil {
		return nil, err
	}
	return hostOutput{p}, nil
}

type hostOutput struct{ *rawPort }

func (p hostOutput) Index() int { return p.ifi.Index }

func (p hostOutput) Check() error {
	current, err := net.InterfaceByName(p.ifi.Name)
	if err != nil {
		return err
	}
	if !sameLAN(current, p.ifi) || !ethernetLAN(current) {
		return tunx.ErrProxyOffLink
	}
	return nil
}

// Router verifies an independent router observed by the host on this LAN.
func (p hostOutput) Router(mac [6]byte, ip netip.Addr) bool {
	return p.Check() == nil && rtnl.RouterNeighbor(p.ifi.Index, ip, mac)
}

func (p hostOutput) Owns(mac [6]byte, ip netip.Addr) bool {
	if !bytes.Equal(p.ifi.HardwareAddr, mac[:]) {
		return false
	}
	now, err := net.InterfaceByIndex(p.ifi.Index)
	if err != nil || !ethernetLAN(now) || !sameLAN(now, p.ifi) {
		return false
	}
	addrs, err := now.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if pr, e := netip.ParsePrefix(a.String()); e == nil && pr.Addr() == ip {
			return true
		}
	}
	return false
}

// Prefilter outgoing DHCP server ports and ND types on the logical LAN.
// Fixed IP headers cover the service traffic emitted by the host. The
// switch verifies the full message, source and destination before delivery.
var hostServiceFilter = []unix.SockFilter{
	{Code: 0x20, K: 0xfffff004}, // SKF_AD_OFF + SKF_AD_PKTTYPE
	{Code: 0x15, K: unix.PACKET_OUTGOING, Jf: 16},
	{Code: 0x28, K: 12}, // EtherType
	{Code: 0x15, K: pkt.EtherIPv4, Jf: 4},
	{Code: 0x30, K: 23}, // IPv4 protocol
	{Code: 0x15, K: pkt.ProtoUDP, Jf: 12},
	{Code: 0x28, K: 34},
	{Code: 0x15, K: 67, Jt: 11, Jf: 10},
	{Code: 0x15, K: pkt.EtherIPv6, Jf: 9},
	{Code: 0x30, K: 20}, // IPv6 next header
	{Code: 0x15, K: pkt.ProtoUDP, Jf: 2},
	{Code: 0x28, K: 54},
	{Code: 0x15, K: 547, Jt: 6, Jf: 5},
	{Code: 0x15, K: pkt.ProtoICMPv6, Jf: 4},
	{Code: 0x30, K: 54},
	{Code: 0x15, K: 134, Jt: 3},
	{Code: 0x15, K: 135, Jt: 2},
	{Code: 0x15, K: 136, Jt: 1},
	{Code: 0x06, K: 0},
	{Code: 0x06, K: 0xffff},
}
