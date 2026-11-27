package pkt

import (
	"bytes"
	"encoding/binary"
)

// GuardDrop identifies untrusted frames carrying DHCPv4 or DHCPv6 replies (UDP source
// port 67, 547), ICMPv6 router advertisements and redirects (134, 137),
// ICMPv4 redirects (type 5), PPPoE PADO and PADS (codes 0x07, 0x65), and
// ARP or ND messages whose link-layer address is not the frame's source
// MAC. Apply it on ingress from untrusted ports.
func GuardDrop(b []byte, f Frame) bool {
	switch f.EtherType {
	case EtherPPPoED:
		if len(b) >= f.L3Off+2 {
			code := b[f.L3Off+1]
			return code == 0x07 || code == 0x65
		}
		return false
	case EtherARP:
		// htype 1, ptype IPv4, hlen 6: the sender hardware address follows
		// the 8-byte fixed part.
		p := b[f.L3Off:]
		return len(p) >= 14 && p[4] == 6 && !bytes.Equal(p[8:14], f.Src[:])
	}
	t := Transport(b, f)
	if !t.OK || !t.First {
		return false
	}
	switch t.Proto {
	case ProtoUDP:
		if len(b) < t.Off+2 {
			return false
		}
		sp := binary.BigEndian.Uint16(b[t.Off:])
		return f.IP == 4 && sp == 67 || f.IP == 6 && sp == 547
	case ProtoICMP:
		return f.IP == 4 && len(b) > t.Off && b[t.Off] == 5
	case ProtoICMPv6:
		if f.IP != 6 || len(b) <= t.Off {
			return false
		}
		var opts int // offset of the ND options in the message
		switch b[t.Off] {
		case 134, 137:
			return true
		case 133: // RS
			opts = 8
		case 135, 136: // NS, NA
			opts = 24
		default:
			return false
		}
		return !ndOptionsMatch(b[min(len(b), t.Off+opts):], f.Src)
	}
	return false
}

// ndOptionsMatch reports whether every source/target link-layer address
// option of an ND message equals src.
func ndOptionsMatch(o []byte, src MAC) bool {
	for len(o) >= 2 {
		n := int(o[1]) * 8
		if n == 0 || len(o) < n {
			return false // malformed: drop
		}
		if (o[0] == 1 || o[0] == 2) && (n < 8 || !bytes.Equal(o[2:8], src[:])) {
			return false
		}
		o = o[n:]
	}
	return true
}
