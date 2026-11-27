package pkt

import (
	"encoding/binary"
	"net/netip"
)

// NeighborQuery solicits the on-link owner of target. An unspecified source
// is an RFC 5227 probe or RFC 4862 duplicate address detection solicitation.
func NeighborQuery(mac MAC, src, target netip.Addr) []byte {
	if target.Is4() {
		return EthFrame(BroadcastMAC, mac, EtherARP, ARPPacket(1, mac, src, MAC{}, target))
	}
	a := target.As16()
	group := [16]byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]}
	dst := netip.AddrFrom16(group)
	icmp := make([]byte, 24, 32)
	icmp[0] = 135
	copy(icmp[8:], a[:])
	if !src.IsUnspecified() {
		icmp = append(icmp, 1, 1)
		icmp = append(icmp, mac[:]...)
	}
	binary.BigEndian.PutUint16(icmp[2:], Checksum(icmp, Pseudo6(src, dst, ProtoICMPv6, len(icmp))))
	p := IPv6Packet(src, dst, ProtoICMPv6, icmp)
	p[7] = 255
	return EthFrame(MAC{0x33, 0x33, 0xff, a[13], a[14], a[15]}, mac, EtherIPv6, p)
}

// Neighbor describes the addresses and Ethernet identity asserted by a plain
// ARP or ND frame. An unspecified Sender on a query probes Target.
type Neighbor struct {
	Sender, Target netip.Addr
	Source         MAC
	Reply          bool
}

// ParseNeighbor decodes an untagged ARP or Neighbor Discovery frame.
func ParseNeighbor(b []byte) (Neighbor, bool) {
	f, ok := ParseFrame(b)
	if !ok || f.VLANs != 0 {
		return Neighbor{}, false
	}
	return FrameNeighbor(b, f)
}

// FrameNeighbor reads ARP or ND from the decoded Ethernet frame, including
// tagged traffic on a trusted LAN.
func FrameNeighbor(b []byte, f Frame) (Neighbor, bool) {
	if f.PPPoE || IsGroup(f.Src) || f.Src == (MAC{}) {
		return Neighbor{}, false
	}
	p := b[f.L3Off:]
	n := Neighbor{Source: f.Src}
	switch f.EtherType {
	case EtherARP:
		if len(p) < 28 || binary.BigEndian.Uint32(p) != 0x00010800 || p[4] != 6 || p[5] != 4 || MAC(p[8:14]) != f.Src {
			return Neighbor{}, false
		}
		op := binary.BigEndian.Uint16(p[6:])
		if op != 1 && op != 2 {
			return Neighbor{}, false
		}
		n.Sender = netip.AddrFrom4([4]byte(p[14:18]))
		n.Target = netip.AddrFrom4([4]byte(p[24:28]))
		n.Reply = op == 2
	case EtherIPv6:
		h, ok := ParseIP(p)
		if !ok || h.Proto != ProtoICMPv6 || p[7] != 255 {
			return Neighbor{}, false
		}
		l := int(binary.BigEndian.Uint16(p[4:]))
		if l < 24 || l > len(p)-40 {
			return Neighbor{}, false
		}
		m := p[40 : 40+l]
		if m[1] != 0 || m[0] != 135 && m[0] != 136 || Checksum(m, Pseudo6(h.Src, h.Dst, ProtoICMPv6, l)) != 0 {
			return Neighbor{}, false
		}
		n.Target = netip.AddrFrom16([16]byte(m[8:24]))
		n.Sender = h.Src
		n.Reply = m[0] == 136
		if n.Target.IsMulticast() || n.Target.IsUnspecified() || n.Reply && n.Sender != n.Target {
			return Neighbor{}, false
		}
		for opts := m[24:]; len(opts) > 0; {
			if len(opts) < 2 || opts[1] == 0 || int(opts[1])*8 > len(opts) {
				return Neighbor{}, false
			}
			if opts[0] == 1 || opts[0] == 2 {
				if opts[1] != 1 || MAC(opts[2:8]) != f.Src || n.Sender.IsUnspecified() || (opts[0] == 2) != n.Reply {
					return Neighbor{}, false
				}
			}
			opts = opts[int(opts[1])*8:]
		}
	default:
		return Neighbor{}, false
	}
	return n, true
}

// Conflicts reports whether the frame claims or probes ip.
func (n Neighbor) Conflicts(ip netip.Addr) bool {
	return n.Sender == ip || (n.Sender.IsUnspecified() && !n.Reply && n.Target == ip)
}
