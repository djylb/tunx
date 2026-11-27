package pkt

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// PrefixInformation is one PIO in an IPv6 Router Advertisement. Offset
// locates the option in the IP packet, for filtering before TAP delivery.
type PrefixInformation struct {
	Prefix             netip.Prefix
	Preferred, Valid   time.Duration
	Offset             int
	OnLink, Autonomous bool
}

// RouterAdvertisement carries independently expiring router and prefix
// advertisements. ICMPOffset is relative to the start of the IPv6 header.
type RouterAdvertisement struct {
	Router     netip.Addr
	Prefixes   []PrefixInformation
	Lifetime   time.Duration
	ICMPOffset int
}

// IsRouterAdvertisement identifies RA packets even when their contents are
// malformed, so a caller can discard them before handing them to a TAP.
func IsRouterAdvertisement(ip []byte) bool {
	t := Transport(ip, Frame{IP: 6})
	return t.OK && t.First && t.Proto == ProtoICMPv6 && len(ip) > t.Off && ip[t.Off] == 134
}

// ParseRouterAdvertisement validates one IPv6 RA and all its option bounds.
// RFC 4861 requires a link-local source, hop limit 255 and a valid checksum.
// Fragmented ND is discarded (RFC 6980).
func ParseRouterAdvertisement(ip []byte) (RouterAdvertisement, bool) {
	t := Transport(ip, Frame{IP: 6})
	if !t.OK || t.Fragment || t.Proto != ProtoICMPv6 || ip[7] != 255 {
		return RouterAdvertisement{}, false
	}
	end := 40 + int(binary.BigEndian.Uint16(ip[4:]))
	if end > len(ip) || end < t.Off+16 {
		return RouterAdvertisement{}, false
	}
	src, dst := netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
	icmp := ip[t.Off:end]
	if !src.IsLinkLocalUnicast() || icmp[0] != 134 || icmp[1] != 0 || Checksum(icmp, Pseudo6(src, dst, ProtoICMPv6, len(icmp))) != 0 {
		return RouterAdvertisement{}, false
	}
	ra := RouterAdvertisement{Router: src, ICMPOffset: t.Off, Lifetime: time.Duration(binary.BigEndian.Uint16(icmp[6:])) * time.Second}
	for off := 16; off < len(icmp); {
		if len(icmp)-off < 2 {
			return RouterAdvertisement{}, false
		}
		n := int(icmp[off+1]) * 8
		if n == 0 || n > len(icmp)-off {
			return RouterAdvertisement{}, false
		}
		if icmp[off] == 3 {
			if n != 32 || icmp[off+2] > 128 {
				return RouterAdvertisement{}, false
			}
			opt := icmp[off : off+n]
			addr := netip.AddrFrom16([16]byte(opt[16:32]))
			p := PrefixInformation{Prefix: netip.PrefixFrom(addr, int(opt[2])).Masked(), Offset: t.Off + off,
				OnLink: opt[3]&0x80 != 0, Autonomous: opt[3]&0x40 != 0,
				Valid:     time.Duration(binary.BigEndian.Uint32(opt[4:])) * time.Second,
				Preferred: time.Duration(binary.BigEndian.Uint32(opt[8:])) * time.Second}
			if p.Preferred > p.Valid || addr.Is4In6() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
				return RouterAdvertisement{}, false
			}
			ra.Prefixes = append(ra.Prefixes, p)
		}
		off += n
	}
	return ra, true
}
