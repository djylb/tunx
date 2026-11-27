package pkt

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// HostLANService identifies neighbor discovery and DHCP messages that may
// originate on a local interface. Verify local transmission separately.
func HostLANService(b []byte, f Frame) bool {
	if f.VLANs != 0 || f.PPPoE || IsGroup(f.Src) || f.Src == (MAC{}) {
		return false
	}
	ip, h, ok := EthernetIP(b, f)
	if !ok {
		return false
	}
	switch h.Proto {
	case ProtoICMPv6:
		if !h.Src.Is6() {
			return false
		}
		if len(ip) > 40 && ip[40] == 134 {
			ra, valid := ParseRouterAdvertisement(ip)
			return valid && (!h.Dst.IsMulticast() || h.Dst == AllNodes) && ndOptionsMatch(ip[ra.ICMPOffset+16:], f.Src)
		}
		_, ok = FrameNeighbor(b, f)
		return ok
	case ProtoUDP:
		_, off, valid := routedHeader(ip, false)
		if !valid || !transportValid(h, ip[off:]) {
			return false
		}
		u := ip[off:]
		port := binary.BigEndian.Uint16(u)
		if h.Src.Is6() {
			return port == 547 && h.DstPort == 546 && dhcp6Reply(u[8:])
		}
		body := u[8:]
		if port != 67 || h.DstPort != 68 || len(body) < 34 {
			return false
		}
		client := MAC(body[28:34])
		if client == (MAC{}) || IsGroup(client) || (f.Dst != BroadcastMAC && f.Dst != client) {
			return false
		}
		m, valid := parseDHCP(body, client, time.Time{})
		return valid && (m.typ == DHCPOffer || m.typ == DHCPAck || m.typ == DHCPNak)
	}
	return false
}

// A direct DHCPv6 server response is Advertise or Reply with a transaction
// ID and a server identifier. Relays and client messages have no exemption.
func dhcp6Reply(b []byte) bool {
	if len(b) < 4 || b[0] != 2 && b[0] != 7 {
		return false
	}
	return dhcp6ServerID(b)
}

func dhcp6ServerID(b []byte) bool {
	server := false
	for b = b[4:]; len(b) != 0; {
		if len(b) < 4 {
			return false
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n > len(b)-4 {
			return false
		}
		if binary.BigEndian.Uint16(b) == 2 {
			if server || n < 3 {
				return false
			}
			server = true
		}
		b = b[4+n:]
	}
	return server
}

// LANServiceRequest returns the local service address in an untagged
// renewal or directed solicitation. The caller verifies the service on the
// explicit attachment and its management exclusions before transmission.
func LANServiceRequest(b []byte, f Frame) (address netip.Addr, renewal, ok bool) {
	if f.VLANs != 0 || f.PPPoE || IsGroup(f.Src) || f.Src == (MAC{}) {
		return netip.Addr{}, false, false
	}
	ip, h, ok := EthernetIP(b, f)
	if !ok {
		return netip.Addr{}, false, false
	}
	if h.Proto == ProtoICMPv6 {
		n, neighbor := FrameNeighbor(b, f)
		if !neighbor || n.Reply || n.Sender.IsUnspecified() {
			return netip.Addr{}, false, false
		}
		target := n.Target.As16()
		group := netip.AddrFrom16([16]byte{0xff, 2, 11: 1, 12: 0xff, 13: target[13], 14: target[14], 15: target[15]})
		unicast := h.Dst == n.Target && !IsGroup(f.Dst)
		multicast := h.Dst == group && f.Dst == (MAC{0x33, 0x33, 0xff, target[13], target[14], target[15]})
		return n.Target, false, unicast || multicast
	}
	if h.Proto != ProtoUDP || IsGroup(f.Dst) || !h.Dst.IsGlobalUnicast() && !h.Dst.IsLinkLocalUnicast() || h.Src.IsUnspecified() {
		return netip.Addr{}, false, false
	}
	_, off, ok := routedHeader(ip, false)
	if !ok || !transportValid(h, ip[off:]) {
		return netip.Addr{}, false, false
	}
	u := ip[off:]
	body := u[8:]
	src := binary.BigEndian.Uint16(u)
	if h.Src.Is6() {
		return h.Dst, true, src == 546 && h.DstPort == 547 && len(body) >= 4 && body[0] == 5 && dhcp6ServerID(body)
	}
	if src != 68 || h.DstPort != 67 || len(body) < 240 || body[0] != 1 || body[1] != 1 || body[2] != 6 || MAC(body[28:34]) != f.Src || netip.AddrFrom4([4]byte(body[12:16])) != h.Src || [4]byte(body[236:240]) != dhcpMagic || binary.BigEndian.Uint32(body[24:28]) != 0 {
		return netip.Addr{}, false, false
	}
	// A RENEWING DHCPREQUEST carries ciaddr and no server identifier or
	// requested-address option. Its lease is keyed to the source MAC.
	request := false
	for opts := body[240:]; len(opts) > 0; {
		switch opts[0] {
		case 0:
			opts = opts[1:]
			continue
		case 255:
			return h.Dst, true, request
		}
		if len(opts) < 2 || int(opts[1])+2 > len(opts) {
			break
		}
		if opts[0] == 53 {
			if request || opts[1] != 1 || opts[2] != DHCPRequest {
				break
			}
			request = true
		}
		if opts[0] == 50 || opts[0] == 54 {
			break
		}
		opts = opts[int(opts[1])+2:]
	}
	return netip.Addr{}, false, false
}
