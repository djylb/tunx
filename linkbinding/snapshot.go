// Package linkbinding negotiates versioned IP address bindings over an ordered,
// authenticated message channel. One Binding represents one end of one link.
//
// Deadlines are time.Time values, and the zero time means an infinite
// lifetime. On the wire they travel as whole Unix seconds between 1 and
// 2^62, so peers need comparable clocks. The package rounds every deadline
// it accepts down to a whole second (Compose and the provider's source), so
// a provider's Binding and Path, the wire value and the client agree, and a
// change within the same second keeps the version.
//
// The provider offers a [Snapshot]. The client installs it, reads it back
// and acknowledges its version, and the provider echoes that. Then each end
// admits packets for the confirmed addresses: before forwarding a packet,
// compare its local address with [Binding.Path]. The transport must be
// ordered and authenticated and passes each message to [Binding.Receive]; a
// new session needs a new channel.
//
// An address, gateway or IPv4 authority that changes loses its grant before
// the new one is installed. A shorter lifetime counts at once, a longer one
// after the confirmation. The other family keeps what was confirmed.
package linkbinding

import (
	"net/netip"
	"slices"
	"time"
)

// Family selects an IP address family.
type Family uint8

// Address families.
const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// FamilyOf returns the family of ip, or zero for an invalid address.
func FamilyOf(ip netip.Addr) Family {
	switch {
	case ip.Is4():
		return IPv4
	case ip.Is6():
		return IPv6
	}
	return 0
}

// String returns "IPv4", "IPv6" or "invalid".
func (f Family) String() string {
	switch f {
	case IPv4:
		return "IPv4"
	case IPv6:
		return "IPv6"
	}
	return "invalid"
}

// Snapshot is a complete offer. Prefixes retain host bits. Each family has at
// most one address and next hop. An empty snapshot withdraws both families.
type Snapshot struct {
	// Addresses holds at most one prefix per family.
	Addresses []netip.Prefix
	// Gateways holds at most one next hop per family, inside that family's
	// prefix or (IPv6) link-local.
	Gateways []netip.Addr
	// DNS lists name servers.
	DNS []netip.Addr
	// Server is the IPv4 address authority, such as a DHCP server. A change
	// of authority revokes the confirmed IPv4 grant.
	Server netip.Addr
	// Expires4 ends the IPv4 address; zero is infinite. A nonzero value
	// requires a Server.
	Expires4 time.Time
	// Preferred6 ends use of the IPv6 address for new flows; zero is infinite.
	Preferred6 time.Time
	// Valid6 ends the IPv6 address; zero is infinite.
	Valid6 time.Time
}

func (s Snapshot) clone() Snapshot {
	s.Addresses = slices.Clone(s.Addresses)
	s.Gateways = slices.Clone(s.Gateways)
	s.DNS = slices.Clone(s.DNS)
	return s
}

func (s Snapshot) equal(t Snapshot) bool {
	return s.Server == t.Server && s.Expires4.Equal(t.Expires4) && s.Preferred6.Equal(t.Preferred6) && s.Valid6.Equal(t.Valid6) &&
		slices.Equal(s.Addresses, t.Addresses) && slices.Equal(s.Gateways, t.Gateways) && slices.Equal(s.DNS, t.DNS)
}

func host(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}

func usable(p netip.Prefix, ip netip.Addr) bool {
	return host(ip) && (!ip.Is4() || p.Bits() >= 31 || p.Masked().Addr() != ip && p.Contains(ip.Next()))
}

// maxSeconds bounds a wire deadline so that time.Unix never wraps.
const maxSeconds = 1 << 62

// encodable reports whether a deadline survives the wire as Unix seconds.
func encodable(t time.Time) bool {
	return t.IsZero() || t.Unix() >= 1 && t.Unix() <= maxSeconds
}

// second rounds a deadline down to the whole second carried on the wire.
// The zero time stays zero.
func second(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return time.Unix(t.Unix(), 0)
}

// normalized returns s with every deadline rounded down to a whole second.
func (s Snapshot) normalized() Snapshot {
	s.Expires4, s.Preferred6, s.Valid6 = second(s.Expires4), second(s.Preferred6), second(s.Valid6)
	return s
}

func (s Snapshot) valid() bool {
	if !encodable(s.Expires4) || !encodable(s.Valid6) || !encodable(s.Preferred6) ||
		!s.Valid6.IsZero() && (s.Preferred6.IsZero() || s.Preferred6.After(s.Valid6)) {
		return false
	}
	var v4, v6 netip.Prefix
	for _, p := range s.Addresses {
		if p.Bits() <= 0 || !usable(p, p.Addr()) {
			return false
		}
		family := &v4
		if p.Addr().Is6() {
			family = &v6
		}
		if family.IsValid() {
			return false
		}
		*family = p
	}
	if !v6.IsValid() && (!s.Valid6.IsZero() || !s.Preferred6.IsZero()) || !s.Expires4.IsZero() && !s.Server.IsValid() {
		return false
	}
	if s.Server.IsValid() && (!v4.IsValid() || !s.Server.Is4() || !host(s.Server) || s.Server == v4.Addr()) {
		return false
	}
	if !s.validGateways(v4, v6) {
		return false
	}
	return !slices.ContainsFunc(s.DNS, func(ip netip.Addr) bool { return !host(ip) })
}

func (s Snapshot) validGateways(v4, v6 netip.Prefix) bool {
	var gw4, gw6 bool
	for _, gw := range s.Gateways {
		p, seen := v4, &gw4
		if gw.Is6() {
			p, seen = v6, &gw6
		}
		if *seen || !p.IsValid() || gw.Zone() != "" || gw == p.Addr() || (!gw.Is6() || !gw.IsLinkLocalUnicast()) && (!p.Contains(gw) || !usable(p, gw)) {
			return false
		}
		*seen = true
	}
	return true
}

func (s Snapshot) without(f Family) Snapshot {
	drop := func(ip netip.Addr) bool { return FamilyOf(ip) == f }
	s.Addresses = slices.DeleteFunc(slices.Clone(s.Addresses), func(p netip.Prefix) bool { return drop(p.Addr()) })
	s.Gateways = slices.DeleteFunc(slices.Clone(s.Gateways), drop)
	s.DNS = slices.DeleteFunc(slices.Clone(s.DNS), drop)
	if f == IPv6 {
		s.Preferred6, s.Valid6 = time.Time{}, time.Time{}
	} else {
		s.Server, s.Expires4 = netip.Addr{}, time.Time{}
	}
	return s
}

// Compose merges independently sourced parts, such as a static configuration
// and the snapshots of live dynamic leases, into one offer. Each part must be
// valid on its own: its gateways, IPv4 Server and deadlines belong to an
// address of the same part. A family whose address appears in more than one
// part is rejected with ErrInvalid. DNS servers of all parts are
// concatenated. Deadlines are rounded down to whole seconds.
func Compose(parts ...Snapshot) (Snapshot, error) {
	var s Snapshot
	var seen [2]bool
	for _, p := range parts {
		if !p.valid() {
			return Snapshot{}, ErrInvalid
		}
		for _, a := range p.Addresses {
			i := 0
			if a.Addr().Is6() {
				i = 1
			}
			if seen[i] {
				return Snapshot{}, ErrInvalid
			}
			seen[i] = true
		}
		s.Addresses = append(s.Addresses, p.Addresses...)
		s.Gateways = append(s.Gateways, p.Gateways...)
		s.DNS = append(s.DNS, p.DNS...)
		if p.Server.IsValid() {
			s.Server = p.Server
		}
		for _, d := range []struct{ to, from *time.Time }{{&s.Expires4, &p.Expires4}, {&s.Preferred6, &p.Preferred6}, {&s.Valid6, &p.Valid6}} {
			if !d.from.IsZero() {
				*d.to = *d.from
			}
		}
	}
	s = s.normalized()
	if !s.valid() {
		return Snapshot{}, ErrInvalid
	}
	return s, nil
}
