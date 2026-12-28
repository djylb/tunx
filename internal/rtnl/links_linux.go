//go:build linux

package rtnl

import (
	"bytes"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// DummyAlias identifies a dummy link created for this name.
func DummyAlias(name string) string { return "tunx:dummy:" + name }

// DeleteTaggedLinks removes only links with the exact alias and link kind.
// Both the dump and the deletes use the same namespace-bound descriptor.
func DeleteTaggedLinks(kind, alias string) error {
	fd, err := socket()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return deleteTaggedLinks(fd, kind, alias, 0)
}

// RemoveDummy removes the tagged dummy by index in its bound namespace.
func (c *IfConfig) RemoveDummy(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return net.ErrClosed
	}
	return deleteTaggedLinks(c.fd, "dummy", DummyAlias(name), c.Index)
}

func deleteTaggedLinks(fd int, kind, alias string, index int) error {
	msgs, err := dump(fd, unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	var errs []error
	for _, body := range msgs {
		if len(body) < unix.SizeofIfInfomsg {
			continue
		}
		linkIndex := int(ne.Uint32(body[4:]))
		if index != 0 && index != linkIndex {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWLINK}, Data: body})
		if err != nil {
			return err
		}
		var tagged, correctKind bool
		for _, a := range attrs {
			switch a.Attr.Type &^ unix.NLA_F_NESTED {
			case unix.IFLA_IFALIAS:
				tagged = string(bytes.TrimSuffix(a.Value, []byte{0})) == alias
			case unix.IFLA_LINKINFO:
				correctKind = linkKind(a.Value) == kind
			}
		}
		if tagged && correctKind {
			m := unix.IfInfomsg{Index: int32(linkIndex)}
			if err := requestOn(fd, unix.RTM_DELLINK, unix.NLM_F_ACK, msgBytes(&m), nil); err != nil && !errors.Is(err, unix.ENODEV) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func nestedAttr(data []byte, key uint16) []byte {
	for len(data) >= 4 {
		n := int(ne.Uint16(data))
		if n < 4 || n > len(data) {
			break
		}
		if ne.Uint16(data[2:])&^unix.NLA_F_NESTED == key {
			return data[4:n]
		}
		data = data[min((n+3)&^3, len(data)):]
	}
	return nil
}

func linkKind(info []byte) string {
	return string(bytes.TrimSuffix(nestedAttr(info, unix.IFLA_INFO_KIND), []byte{0}))
}

// MACConstraint identifies links that cannot host a private macvlan.
// A child in another namespace is invisible here; creation can still fail.
func MACConstraint(index int) (string, error) {
	fd, err := socket()
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(fd) }()
	msgs, err := dump(fd, unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.AF_UNSPEC)
	if err != nil {
		return "", err
	}
	for _, body := range msgs {
		if len(body) < unix.SizeofIfInfomsg {
			continue
		}
		attrs := body[unix.SizeofIfInfomsg:]
		own := int(ne.Uint32(body[4:])) == index
		if !own {
			parent := nestedAttr(attrs, unix.IFLA_LINK)
			if len(parent) < 4 || int(ne.Uint32(parent)) != index || nestedAttr(attrs, unix.IFLA_LINK_NETNSID) != nil {
				continue
			}
		}
		info := nestedAttr(attrs, unix.IFLA_LINKINFO)
		switch linkKind(info) {
		case "ipvlan":
			if own {
				return "ipvlan", nil
			}
			return "ipvlan parent", nil
		case "macvlan":
			mode := nestedAttr(nestedAttr(info, unix.IFLA_INFO_DATA), unix.IFLA_MACVLAN_MODE)
			const passthru = 8
			if len(mode) >= 4 && ne.Uint32(mode) == passthru {
				return "macvlan passthru", nil
			}
		}
	}
	return "", nil
}
