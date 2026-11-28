// Package lanlease acquires and keeps addresses for a station on an
// exclusively owned Ethernet port. It selects SLAAC addresses from router
// advertisements, runs ARP and IPv6 duplicate address detection, and tracks
// DHCPv4 acquisition and renewal, router expiry and conflicts in the
// caller's event loop.
//
// The package outputs leases; turning them into an address plan is up to the
// caller. All deadlines are time.Time values. A zero ValidUntil or
// PreferredUntil means an infinite lifetime, and a zero GatewayUntil means the
// router is not a default router.
//
// The package is a sans-IO state machine: it owns no timer or goroutine and
// reads no clock, so it takes no timeshim.Clock. Every function and method
// that depends on time takes the current time from the caller, which also
// schedules wakeups from the client, monitor and probe deadlines.
package lanlease

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/djylb/tunx/pkt"
)

// Errors returned by the package.
var (
	// ErrInvalid reports an invalid argument, lease or selection.
	ErrInvalid = errors.New("lanlease: invalid argument")
	// ErrConflict reports that another station claimed a candidate address.
	ErrConflict = errors.New("lanlease: address conflict")
)

const slaacBits = 64

// infinite is the RA lifetime that never expires (RFC 4861).
const infinite = time.Duration(math.MaxUint32) * time.Second

// SLAAC is an address selected from autonomous on-link /64 prefixes and the
// verified router that advertised it. The default router and the address
// expire independently.
type SLAAC struct {
	// Address is the selected address with its /64 prefix length.
	Address netip.Prefix
	// Router is the link-local source of the selecting advertisement.
	Router netip.Addr
	// PreferredUntil ends use of the address for new flows; zero is infinite.
	PreferredUntil time.Time
	// ValidUntil ends the address; zero is infinite.
	ValidUntil time.Time
	// GatewayUntil ends the router's default route; zero means none.
	GatewayUntil time.Time
}

func live(end, now time.Time) bool { return end.IsZero() || now.Before(end) }

// earlier returns the sooner of two deadlines, treating zero as never.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func until(now time.Time, lifetime time.Duration) time.Time {
	if lifetime == infinite {
		return time.Time{}
	}
	return now.Add(lifetime)
}

// Gateway returns the advertised next hop while its router lifetime is live.
func (s SLAAC) Gateway(now time.Time) netip.Addr {
	if s.GatewayUntil.IsZero() || !now.Before(s.GatewayUntil) {
		return netip.Addr{}
	}
	return s.Router
}

// Live reports whether the selected address is still valid.
func (s SLAAC) Live(now time.Time) bool { return s.Address.IsValid() && live(s.ValidUntil, now) }

// NextChange is the next router withdrawal or address expiry. A zero time
// means that nothing is scheduled.
func (s SLAAC) NextChange() time.Time {
	if !s.Address.IsValid() {
		return time.Time{}
	}
	return earlier(s.ValidUntil, s.GatewayUntil)
}

// At removes an expired address or default router.
func (s SLAAC) At(now time.Time) SLAAC {
	if !s.Live(now) {
		return SLAAC{}
	}
	if !s.Gateway(now).IsValid() {
		s.GatewayUntil = time.Time{}
	}
	return s
}

func unicastMAC(mac pkt.MAC) bool { return mac != (pkt.MAC{}) && mac[0]&1 == 0 }

func linkLocalRouter(ip netip.Addr) bool {
	return ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == ""
}

func eligible(p pkt.PrefixInformation, allow func(netip.Prefix) bool) bool {
	return p.OnLink && p.Autonomous && p.Prefix.Bits() == slaacBits && host(p.Prefix.Addr()) &&
		p.Valid >= 0 && p.Preferred >= 0 && p.Preferred <= p.Valid && (allow == nil || allow(p.Prefix))
}

// SelectOptions configures SLAAC address selection.
type SelectOptions struct {
	// MAC derives the modified EUI-64 interface identifier. It must be a
	// unicast address.
	MAC pkt.MAC
	// Allow optionally further restricts eligible prefixes.
	Allow func(netip.Prefix) bool
}

// Update applies an authenticated router advertisement and returns the new
// selection. A live router stays pinned. Among replacements the lowest
// preferred address wins. An invalid advertisement leaves s unchanged.
func (s SLAAC) Update(ra pkt.RouterAdvertisement, now time.Time, o SelectOptions) SLAAC {
	if !unicastMAC(o.MAC) || !linkLocalRouter(ra.Router) || ra.Lifetime < 0 {
		return s
	}
	if s.Address.IsValid() && live(s.ValidUntil, now) && s.Router != ra.Router {
		return s
	}
	sel := s
	if !live(sel.ValidUntil, now) {
		sel = SLAAC{}
	}
	var gateway time.Time
	if ra.Lifetime > 0 {
		gateway = now.Add(ra.Lifetime)
	}
	if sel.Router == ra.Router {
		sel.GatewayUntil = gateway
	}
	mac := o.MAC
	var best SLAAC
	for _, p := range ra.Prefixes {
		if !eligible(p, o.Allow) {
			continue
		}
		ip := p.Prefix.Masked().Addr().As16()
		copy(ip[8:], []byte{mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
		next := SLAAC{Address: netip.PrefixFrom(netip.AddrFrom16(ip), slaacBits), Router: ra.Router,
			PreferredUntil: until(now, p.Preferred), ValidUntil: until(now, p.Valid), GatewayUntil: gateway}
		if next.Address == sel.Address {
			sel = next
		}
		if p.Preferred > 0 && (!best.Address.IsValid() || next.Address.Compare(best.Address) < 0) {
			best = next
		}
	}
	switch {
	case sel.Address.IsValid() && live(sel.PreferredUntil, now):
		return sel
	case best.Address.IsValid():
		return best
	case sel.Address.IsValid() && live(sel.ValidUntil, now):
		return sel
	}
	return SLAAC{}
}

// valid reports whether s is empty or a well-formed selection.
func (s SLAAC) valid() bool {
	if s == (SLAAC{}) {
		return true
	}
	return s.Address.Bits() == slaacBits && s.Address.Addr().Is6() && host(s.Address.Addr()) && linkLocalRouter(s.Router) &&
		(s.ValidUntil.IsZero() || !s.PreferredUntil.IsZero() && !s.PreferredUntil.After(s.ValidUntil))
}

// RouterSolicitation builds an Ethernet solicitation from an unconfigured
// interface to the IPv6 all-routers multicast address.
func RouterSolicitation(mac pkt.MAC) []byte {
	const solicitation, ndHopLimit = 133, 255
	body := []byte{solicitation, 0, 0, 0, 0, 0, 0, 0}
	src, dst := netip.IPv6Unspecified(), netip.IPv6LinkLocalAllRouters()
	binary.BigEndian.PutUint16(body[2:], pkt.Checksum(body, pkt.Pseudo6(src, dst, pkt.ProtoICMPv6, len(body))))
	ip := pkt.IPv6Packet(src, dst, pkt.ProtoICMPv6, body)
	ip[7] = ndHopLimit
	return pkt.EthFrame(pkt.MAC{0x33, 0x33, 0, 0, 0, 2}, mac, pkt.EtherIPv6, ip)
}

func host(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}

// usable reports whether ip is a station address in p (not the IPv4 network
// or broadcast address on subnets wider than /31).
func usable(p netip.Prefix, ip netip.Addr) bool {
	return host(ip) && (!ip.Is4() || p.Bits() >= 31 || p.Masked().Addr() != ip && p.Contains(ip.Next()))
}

func validPrefix(p netip.Prefix) bool { return p.Bits() > 0 && usable(p, p.Addr()) }
