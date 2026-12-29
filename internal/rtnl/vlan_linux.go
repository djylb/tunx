//go:build linux

package rtnl

import (
	"fmt"
	"net"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// VLANLink finds an existing 802.1Q child by identity, independent of its name.
func VLANLink(parent int, vid uint16) (*net.Interface, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	rows, err := dump(fd, unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if len(row) < unix.SizeofIfInfomsg {
			continue
		}
		attrs := row[unix.SizeofIfInfomsg:]
		link := nestedAttr(attrs, unix.IFLA_LINK)
		if len(link) < 4 || int(ne.Uint32(link)) != parent {
			continue
		}
		info := nestedAttr(attrs, unix.IFLA_LINKINFO)
		if linkKind(info) != "vlan" {
			continue
		}
		data := nestedAttr(info, unix.IFLA_INFO_DATA)
		id := nestedAttr(data, unix.IFLA_VLAN_ID)
		if len(id) >= 2 && ne.Uint16(id) == vid {
			return net.InterfaceByIndex(int(ne.Uint32(row[4:])))
		}
	}
	return nil, nil
}

// AddVLAN creates a down 802.1Q link.
func AddVLAN(name string, parent int, vid uint16) (*net.Interface, error) {
	attrs := attr(nil, unix.IFLA_IFNAME, append([]byte(name), 0))
	attrs = attrU32(attrs, unix.IFLA_LINK, uint32(parent))
	data := attr(nil, unix.IFLA_VLAN_ID, ne.AppendUint16(nil, vid))
	info := attr(nil, unix.IFLA_INFO_KIND, []byte("vlan"))
	info = attr(info, unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, data)
	return addTaggedLink(name, "tunx:vlan:"+name, attr(attrs, unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info))
}

// if_bridge.h, IFLA_AF_SPEC in an AF_BRIDGE link message.
const (
	vlanInfo     = 2
	portPVID     = 2
	portUntagged = 4
)

// BridgePortVLANs replaces only the new, still down, TAP's default
// membership. The bridge and existing ports are only read.
func BridgePortVLANs(master, port int, vid uint16) error {
	fd, err := socket()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	rows, err := dump(fd, unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.AF_BRIDGE)
	if err != nil {
		return err
	}
	var own, existing []uint16
	for _, row := range rows {
		if len(row) < unix.SizeofIfInfomsg {
			continue
		}
		idx := int(ne.Uint32(row[4:]))
		attrs := row[unix.SizeofIfInfomsg:]
		link := nestedAttr(attrs, unix.IFLA_MASTER)
		if idx != master && idx != port && (len(link) < 4 || int(ne.Uint32(link)) != master) {
			continue
		}
		for a := nestedAttr(attrs, unix.IFLA_AF_SPEC); len(a) >= 4; {
			n := int(ne.Uint16(a))
			if n < 4 || n > len(a) {
				return syscall.EBADMSG
			}
			if n >= 8 && ne.Uint16(a[2:]) == vlanInfo {
				id := ne.Uint16(a[6:])
				if idx == port {
					own = append(own, id)
				} else {
					existing = append(existing, id)
				}
			}
			a = a[min((n+3)&^3, len(a)):]
		}
	}
	slices.Sort(existing)
	ids := slices.Compact(existing)
	flags := uint16(0)
	if vid != 0 {
		if !slices.Contains(ids, vid) {
			return fmt.Errorf("tunx: VLAN %d missing on bridge", vid)
		}
		ids = []uint16{vid}
		flags = portPVID | portUntagged
	}
	update := func(op uint16, tags []uint16, flags uint16) error {
		if len(tags) == 0 {
			return nil
		}
		var b []byte
		for _, id := range tags {
			b = attr(b, vlanInfo, ne.AppendUint16(ne.AppendUint16(nil, flags), id))
		}
		msg := unix.IfInfomsg{Family: unix.AF_BRIDGE, Index: int32(port)}
		return requestOn(fd, op, unix.NLM_F_ACK, msgBytes(&msg), attr(nil, unix.IFLA_AF_SPEC, b))
	}
	if err = update(unix.RTM_DELLINK, own, 0); err != nil {
		return err
	}
	return update(unix.RTM_SETLINK, ids, flags)
}
