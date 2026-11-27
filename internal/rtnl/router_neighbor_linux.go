//go:build linux

package rtnl

import (
	"bytes"
	"net/netip"

	"golang.org/x/sys/unix"
)

// RouterNeighbor verifies a router's scoped IPv6 and link-layer identity
// against the kernel's neighbor entry on the selected LAN.
func RouterNeighbor(index int, addr netip.Addr, mac [6]byte) bool {
	fd, err := socket()
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	match := false
	err = walkDump(fd, unix.RTM_GETNEIGH, unix.RTM_NEWNEIGH, unix.AF_INET6, 1, func(b []byte) {
		if b[0] != unix.AF_INET6 || int(ne.Uint32(b[4:8])) != index || b[10]&unix.NTF_ROUTER == 0 || ne.Uint16(b[8:10])&(unix.NUD_REACHABLE|unix.NUD_STALE|unix.NUD_DELAY|unix.NUD_PROBE|unix.NUD_PERMANENT) == 0 {
			return
		}
		var dst netip.Addr
		var hw []byte
		for a := b[12:]; len(a) >= 4; {
			n := int(ne.Uint16(a))
			if n < 4 || n > len(a) {
				return
			}
			switch ne.Uint16(a[2:]) {
			case unix.NDA_DST:
				dst, _ = netip.AddrFromSlice(a[4:n])
			case unix.NDA_LLADDR:
				hw = a[4:n]
			}
			a = a[min((n+3)&^3, len(a)):]
		}
		match = match || dst == addr && bytes.Equal(hw, mac[:])
	})
	return err == nil && match
}
