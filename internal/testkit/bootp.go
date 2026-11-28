// Package testkit holds helpers shared by the library tests.
package testkit

import (
	"encoding/binary"
	"net/netip"

	"github.com/djylb/tunx/pkt"
)

// BOOTP builds a BOOTP/DHCP body for the client MAC with the given options.
func BOOTP(op byte, xid uint32, ciaddr, yiaddr netip.Addr, client pkt.MAC, giaddr uint32, opts ...[]byte) []byte {
	m := make([]byte, 240, 300)
	m[0], m[1], m[2] = op, 1, 6
	binary.BigEndian.PutUint32(m[4:], xid)
	if ciaddr.IsValid() {
		a := ciaddr.As4()
		copy(m[12:], a[:])
	}
	if yiaddr.IsValid() {
		a := yiaddr.As4()
		copy(m[16:], a[:])
	}
	binary.BigEndian.PutUint32(m[24:], giaddr)
	copy(m[28:], client[:])
	copy(m[236:], []byte{99, 130, 83, 99})
	for _, o := range opts {
		m = append(m, o...)
	}
	return append(m, 255)
}
