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
				for inner := a.Value; len(inner) >= 4; {
					n := int(ne.Uint16(inner))
					if n < 4 || n > len(inner) {
						break
					}
					if ne.Uint16(inner[2:]) == unix.IFLA_INFO_KIND {
						correctKind = string(bytes.TrimSuffix(inner[4:n], []byte{0})) == kind
					}
					inner = inner[min((n+3)&^3, len(inner)):]
				}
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
