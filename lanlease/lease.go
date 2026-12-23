package lanlease

import (
	"net/netip"
	"time"

	"github.com/djylb/tunx/pkt"
)

// Lease holds an acquired DHCPv4 binding and its advertised settings.
type Lease struct {
	Addr   netip.Prefix
	Router netip.Addr
	DNS    []netip.Addr
	Server netip.Addr
	// Acquired is when the ACK arrived, on the clock of the link; T1, T2,
	// Time the renewal, rebinding and lease times (Time 0: infinite).
	Acquired     time.Time
	T1, T2, Time time.Duration

	serverMAC pkt.MAC
}

// Expiry returns when the lease ends, or the zero time for an infinite
// lease. It is safe on a nil lease.
func (l *Lease) Expiry() time.Time {
	if l == nil || l.Time == 0 {
		return time.Time{}
	}
	return l.Acquired.Add(l.Time)
}

// LeaseEnd says how a client gives up a DHCPv4 lease.
type LeaseEnd uint8

// Ways to end a lease.
const (
	// LeaseRelease returns an address the client no longer uses.
	LeaseRelease LeaseEnd = iota + 1
	// LeaseDecline reports an address that conflicted on the server's LAN.
	LeaseDecline
)

// String returns "release", "decline" or "invalid".
func (e LeaseEnd) String() string {
	switch e {
	case LeaseRelease:
		return "release"
	case LeaseDecline:
		return "decline"
	}
	return "invalid"
}
