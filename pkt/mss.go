package pkt

import "encoding/binary"

// ClampMSS lowers the MSS option of a TCP SYN or SYN-ACK in frame b so
// that a full segment fits payload, the local datagram payload: payload minus the Ethernet header, the VLAN
// tags, the PPPoE header, the IP header and the TCP header. IPv4 and IPv6,
// also inside a PPPoE session frame; the TCP checksum is updated
// incrementally (RFC 1624). It reports whether b changed. payload ≤ 0 (no
// datagrams: everything is a capsule anyway) changes nothing.
func ClampMSS(b []byte, f Frame, payload int) bool {
	if payload <= 0 || f.IP == 0 {
		return false
	}
	t := Transport(b, f)
	if !t.OK || !t.First || t.Proto != ProtoTCP || len(b) < t.Off+20 {
		return false
	}
	tcp := b[t.Off:]
	if tcp[13]&0x02 == 0 { // SYN
		return false
	}
	ipHdr := 20
	if f.IP == 6 {
		ipHdr = 40
	}
	limit := payload - f.L3Off - ipHdr - 20
	if limit <= 0 {
		return false
	}
	end := min(int(tcp[12]>>4)*4, len(tcp))
	for i := 20; i < end; {
		switch tcp[i] {
		case 0:
			return false
		case 1:
			i++
			continue
		}
		if i+1 >= end || tcp[i+1] < 2 || i+int(tcp[i+1]) > end {
			return false
		}
		if tcp[i] == 2 && tcp[i+1] == 4 {
			mss := tcp[i+2 : i+4]
			if int(binary.BigEndian.Uint16(mss)) <= limit {
				return false
			}
			old := [2]byte(mss)
			binary.BigEndian.PutUint16(mss, uint16(limit))
			lowered := [2]byte(mss)
			if i%2 != 0 { // the value lies across two checksum words
				old[0], old[1] = old[1], old[0]
				lowered[0], lowered[1] = lowered[1], lowered[0]
			}
			sum := adjust(binary.BigEndian.Uint16(tcp[16:]), old[:], lowered[:])
			binary.BigEndian.PutUint16(tcp[16:], sum)
			return true
		}
		i += int(tcp[i+1])
	}
	return false
}

// ClampMSSIP is ClampMSS for an IP packet without a link header: a full segment fits payload minus the IP and TCP
// headers.
func ClampMSSIP(p []byte, payload int) bool {
	if len(p) == 0 || p[0]>>4 != 4 && p[0]>>4 != 6 {
		return false
	}
	return ClampMSS(p, Frame{IP: p[0] >> 4}, payload)
}
