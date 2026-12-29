package pkt

import "encoding/binary"

// Ethernet frame parsing for Ethernet links: at
// most two VLAN tags (802.1Q/802.1ad) are walked, and a PPPoE session
// frame carrying IPv4/IPv6 is looked into; anything deeper is opaque.

// Ethertypes.
const (
	EtherIPv4   = 0x0800
	EtherARP    = 0x0806
	EtherIPv6   = 0x86dd
	EtherVLAN   = 0x8100
	EtherQinQ   = 0x88a8
	EtherPPPoED = 0x8863
	EtherPPPoES = 0x8864
)

// EthHeader is the Ethernet header without tags; VLANTag one tag; pppoeHdr
// the PPPoE session header with the PPP protocol number.
const (
	EthHeader = 14
	VLANTag   = 4
	pppoeHdr  = 8
)

// MaxLen is the frame limit for this Ethernet header at the link MTU.
func (f Frame) MaxLen(mtu int) int { return mtu + EthHeader + f.VLANs*VLANTag }

// MAC is an Ethernet hardware address.
type MAC = [6]byte

// Frame is what the switch, the guard and the MSS clamp read of a
// frame.
type Frame struct {
	VLANs int
	VLAN  uint16 // outer VLAN ID, zero for untagged or priority tagged
	// L3Off is the offset of the network header: after the tags, and after
	// the PPPoE+PPP header of a PPPoE session frame carrying IP.
	L3Off     int
	Dst, Src  MAC
	EtherType uint16 // after the tags
	IP        uint8  // 4 or 6: an IP packet at l3
	PPPoE     bool   // the IP packet is inside a PPPoE session frame
}

// ParseFrame reads b's Ethernet header; false when b is shorter than one.
func ParseFrame(b []byte) (Frame, bool) {
	var f Frame
	if len(b) < EthHeader {
		return f, false
	}
	f.Dst, f.Src = MAC(b[0:6]), MAC(b[6:12])
	off := 12
	et := binary.BigEndian.Uint16(b[off:])
	for f.VLANs < 2 && (et == EtherVLAN || et == EtherQinQ) {
		if len(b) < off+VLANTag+2 {
			return f, false
		}
		if f.VLANs == 0 {
			f.VLAN = binary.BigEndian.Uint16(b[off+2:]) & 0xfff
		}
		off += VLANTag
		f.VLANs++
		et = binary.BigEndian.Uint16(b[off:])
	}
	off += 2
	f.EtherType, f.L3Off = et, off
	switch et {
	case EtherIPv4:
		f.IP = 4
	case EtherIPv6:
		f.IP = 6
	case EtherPPPoES:
		if len(b) >= off+pppoeHdr {
			switch binary.BigEndian.Uint16(b[off+6:]) {
			case 0x0021:
				f.IP, f.PPPoE, f.L3Off = 4, true, off+pppoeHdr
			case 0x0057:
				f.IP, f.PPPoE, f.L3Off = 6, true, off+pppoeHdr
			}
		}
	}
	return f, true
}

// IsGroup reports a broadcast or multicast address.
func IsGroup(m MAC) bool { return m[0]&1 != 0 }

// IsLinkLocalGroup reports 01:80:C2:00:00:00–0F (STP, LACP, 802.1X, LLDP…),
// never forwarded.
func IsLinkLocalGroup(m MAC) bool {
	return m[0] == 0x01 && m[1] == 0x80 && m[2] == 0xc2 && m[3] == 0 && m[4] == 0 && m[5] <= 0x0f
}

// L4 is the transport of an IP packet in a frame: proto, the offset of its
// header in the frame, and first: not a non-first fragment.
type L4 struct {
	Off      int
	Proto    uint8
	First    bool
	Fragment bool // an IPv6 fragment header, including an atomic fragment
	OK       bool
}

// Transport finds the transport header of f's IP packet in b. IPv6
// extension headers (hop-by-hop, routing, destination options, authentication, fragment)
// are walked within the packet bounds.
func Transport(b []byte, f Frame) L4 {
	p := b[f.L3Off:]
	switch f.IP {
	case 4:
		if len(p) < 20 || p[0]>>4 != 4 {
			return L4{}
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return L4{}
		}
		fo := binary.BigEndian.Uint16(p[6:8])
		return L4{Proto: p[9], Off: f.L3Off + ihl, First: fo&0x1fff == 0, OK: true}
	case 6:
		if len(p) < 40 || p[0]>>4 != 6 {
			return L4{}
		}
		nh, off, first := p[6], 40, true
		fragment := false
		for {
			switch nh {
			case 0, 43, 60:
				if len(p) < off+8 {
					return L4{}
				}
				nh, off = p[off], off+(int(p[off+1])+1)*8
				continue
			case 51:
				if len(p) < off+12 || p[off+1] == 0 {
					return L4{}
				}
				nh, off = p[off], off+(int(p[off+1])+2)*4
				continue
			case 44:
				if fragment || len(p) < off+8 {
					return L4{}
				}
				fragment = true
				first = binary.BigEndian.Uint16(p[off+2:])&0xfff8 == 0
				nh, off = p[off], off+8
				continue
			}
			break
		}
		if len(p) < off {
			return L4{}
		}
		return L4{Proto: nh, Off: f.L3Off + off, First: first, Fragment: fragment, OK: true}
	}
	return L4{}
}

// IsControl reports a frame of the IsControl class of the broadcast limits:
// ARP, IGMP, ICMPv6 ND/RS/RA/MLD, DHCPv4/v6 and PPPoE
// discovery; the rest of the broadcast and multicast is the other class.
func IsControl(b []byte, f Frame) bool {
	switch f.EtherType {
	case EtherARP, EtherPPPoED:
		return true
	}
	t := Transport(b, f)
	if !t.OK || !t.First {
		return false
	}
	switch {
	case f.IP == 4 && t.Proto == 2: // IGMP
		return true
	case f.IP == 6 && t.Proto == ProtoICMPv6 && len(b) > t.Off:
		switch b[t.Off] {
		case 130, 131, 132, 133, 134, 135, 136, 137, 143:
			return true
		}
	case t.Proto == ProtoUDP && len(b) >= t.Off+4:
		switch binary.BigEndian.Uint16(b[t.Off+2:]) {
		case 67, 68, 546, 547:
			return true
		}
	}
	return false
}
