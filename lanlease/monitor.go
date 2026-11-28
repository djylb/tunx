package lanlease

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/tunx/pkt"
)

// Leases are the dynamic addresses of one port. A nil DHCP lease or an empty
// SLAAC selection independently leaves that family to static configuration.
type Leases struct {
	// DHCP is the trusted IPv4 lease, or nil.
	DHCP *pkt.Lease
	// SLAAC is the selected IPv6 address, or the zero value.
	SLAAC SLAAC
}

// At drops an expired DHCP lease and an expired SLAAC address or router.
func (l Leases) At(now time.Time) Leases {
	if end := l.DHCP.Expiry(); !end.IsZero() && !now.Before(end) {
		l.DHCP = nil
	}
	l.SLAAC = l.SLAAC.At(now)
	return l
}

func (l Leases) clone() Leases {
	l.DHCP = cloneLease(l.DHCP)
	return l
}

func (l Leases) addresses(base []netip.Prefix) []netip.Prefix {
	if l.DHCP != nil {
		base = append(base, l.DHCP.Addr)
	}
	if l.SLAAC.Address.IsValid() {
		base = append(base, l.SLAAC.Address)
	}
	return base
}

func cloneLease(l *pkt.Lease) *pkt.Lease {
	if l == nil {
		return nil
	}
	c := *l
	c.DNS = slices.Clone(l.DNS)
	return &c
}

// Config injects the exclusive Ethernet port and optional host policy into
// a Monitor. Callbacks run synchronously on the monitor's event loop and must
// not call back into the monitor.
type Config struct {
	// Port writes whole Ethernet frames on the monitored link. Required.
	Port io.Writer
	// Static lists the port's fixed addresses, at most one per family. A
	// family with a static address takes no lease.
	Static []netip.Prefix
	// Initial holds previously probed leases adopted without another probe.
	Initial Leases
	// OnCheck optionally vets a candidate address before it is probed.
	// Returning ErrConflict declines a DHCP lease; any error drops the candidate.
	OnCheck func(netip.Prefix) error
	// OnReserve optionally replaces this port's address reservations
	// atomically. Returning false keeps the previous reservations.
	OnReserve func([]netip.Prefix) bool
	// OnFinish optionally ends a DHCP lease the monitor no longer uses,
	// declining a conflicting address and releasing any other. The
	// signature matches pkt.DHCPClient.FinishLease.
	OnFinish func(*pkt.Lease, pkt.LeaseEnd)
	// OnChange optionally receives each new set of probed, live leases. An
	// error closes the monitor and is returned from the triggering call.
	OnChange func(Leases) error
	// Probes configures duplicate address detection.
	Probes ProbeConfig
	// MAC is the port's unicast hardware address. Required.
	MAC pkt.MAC
}

// Monitor tracks DHCP renewals, router changes and duplicate address
// detection on an exclusive port. Drive it from a single event loop: pass
// lease changes to DHCP, SLAAC selections to SetSLAAC and parsed neighbor
// frames to Neighbor, and call Advance at Deadline. Recheck Deadline after
// every call.
//
// When a reservation cannot be replaced, even after dropping the candidate
// that needed it, the monitor closes and the call returns ErrConflict. An
// error from OnChange or from sending probes also closes it. A conflict on a
// static address returns ErrConflict and leaves the monitor open.
type Monitor struct {
	cfg             Config
	static          []netip.Prefix
	active, pending Leases
	probe           *Probe
	closed          bool
}

// New starts a monitor with the static configuration and previously probed
// leases. On success it owns the reservations and releases them on Close.
func New(now time.Time, c Config) (*Monitor, error) {
	if c.Port == nil || !unicastMAC(c.MAC) || !c.Probes.valid() {
		return nil, ErrInvalid
	}
	m := &Monitor{cfg: c, static: slices.Clone(c.Static)}
	var v4, v6 bool
	for _, p := range m.static {
		family := &v4
		if p.Addr().Is6() {
			family = &v6
		}
		if !validPrefix(p) || *family {
			return nil, ErrInvalid
		}
		*family = true
	}
	initial := c.Initial.clone()
	if initial.DHCP != nil && !m.validLease(initial.DHCP) || !m.validSLAAC(now, initial.SLAAC) {
		return nil, ErrInvalid
	}
	m.active = initial.At(now)
	if !m.reserve() {
		return nil, ErrConflict
	}
	return m, nil
}

func (m *Monitor) staticFamily(v6 bool) bool {
	return slices.ContainsFunc(m.static, func(p netip.Prefix) bool { return p.Addr().Is6() == v6 })
}

func (m *Monitor) validLease(l *pkt.Lease) bool {
	a := l.Addr.Addr()
	if m.staticFamily(false) || l.Time < 0 || !a.Is4() || !validPrefix(l.Addr) || !l.Server.Is4() || !host(l.Server) || l.Server == a {
		return false
	}
	if l.Router.IsValid() && (!l.Router.Is4() || l.Router == a || !l.Addr.Contains(l.Router) || !usable(l.Addr, l.Router)) {
		return false
	}
	return !slices.ContainsFunc(l.DNS, func(ip netip.Addr) bool { return !ip.Is4() || !host(ip) })
}

// validSLAAC rejects a live selection in a family with a static address. An
// expired selection is dropped instead.
func (m *Monitor) validSLAAC(now time.Time, s SLAAC) bool {
	return s.valid() && (!s.Live(now) || !m.staticFamily(true))
}

func (m *Monitor) reserve() bool {
	if m.cfg.OnReserve == nil {
		return true
	}
	return m.cfg.OnReserve(m.pending.addresses(m.active.addresses(slices.Clone(m.static))))
}

func (m *Monitor) finish(l *pkt.Lease, end pkt.LeaseEnd) {
	if l != nil && m.cfg.OnFinish != nil {
		m.cfg.OnFinish(l, end)
	}
}

// conflict closes the monitor after a reservation failure.
func (m *Monitor) conflict() error {
	m.Close()
	return ErrConflict
}

func (m *Monitor) publish(next Leases) error {
	m.active = next
	if !m.reserve() {
		return m.conflict()
	}
	if m.cfg.OnChange == nil {
		return nil
	}
	err := m.cfg.OnChange(next.clone())
	if err != nil {
		m.Close()
	}
	return err
}

func (m *Monitor) check(p netip.Prefix) error {
	if m.cfg.OnCheck != nil {
		return m.cfg.OnCheck(p)
	}
	return nil
}

// Leases returns the probed leases currently in use. The caller owns the result.
func (m *Monitor) Leases() Leases { return m.active.clone() }

// SLAAC returns the selection to update with the next router advertisement,
// including an address still undergoing duplicate address detection.
func (m *Monitor) SLAAC() SLAAC {
	if m.pending.SLAAC.Address.IsValid() {
		return m.pending.SLAAC
	}
	return m.active.SLAAC
}

// DHCP supplies an authenticated lease event. A nil lease withdraws IPv4.
// A different address is reserved and probed before publication.
func (m *Monitor) DHCP(now time.Time, l *pkt.Lease) error {
	if m.closed {
		return net.ErrClosed
	}
	if l != nil {
		if !m.validLease(l) {
			return ErrInvalid
		}
		l = cloneLease(l)
		if end := l.Expiry(); !end.IsZero() && !now.Before(end) {
			l = nil
		} else if err := m.check(l.Addr); err != nil {
			end := pkt.LeaseRelease
			if errors.Is(err, ErrConflict) {
				end = pkt.LeaseDecline
			}
			m.finish(l, end)
			l = nil
		}
	}
	if l != nil && m.pending.DHCP != nil && m.pending.DHCP.Addr.Addr() == l.Addr.Addr() {
		m.pending.DHCP = l
		return nil
	}
	if m.pending.DHCP != nil {
		m.pending.DHCP, m.probe = nil, nil
	}
	next := m.active
	if l == nil || next.DHCP != nil && next.DHCP.Addr.Addr() == l.Addr.Addr() {
		next.DHCP = l
		if err := m.publish(next); err != nil {
			return err
		}
		return m.probeStep(now)
	}
	if next.DHCP != nil {
		next.DHCP = nil
		if err := m.publish(next); err != nil {
			return err
		}
	}
	m.pending.DHCP = l
	if !m.reserve() {
		m.finish(l, pkt.LeaseDecline)
		m.pending.DHCP = nil
		if !m.reserve() {
			return m.conflict()
		}
	}
	m.probe = nil
	return m.probeStep(now)
}

// SetSLAAC applies an authenticated SLAAC selection, probing a changed
// address. The zero selection withdraws IPv6. A live selection is invalid
// when IPv6 has a static address; an expired one withdraws IPv6.
func (m *Monitor) SetSLAAC(now time.Time, s SLAAC) error {
	if m.closed {
		return net.ErrClosed
	}
	if !m.validSLAAC(now, s) {
		return ErrInvalid
	}
	s = s.At(now)
	if s.Address.IsValid() && m.pending.SLAAC.Address == s.Address {
		m.pending.SLAAC = s
		return nil
	}
	if m.pending.SLAAC.Address.IsValid() {
		m.pending.SLAAC, m.probe = SLAAC{}, nil
	}
	next := m.active
	if !s.Address.IsValid() || s.Address == next.SLAAC.Address {
		next.SLAAC = s
		if err := m.publish(next); err != nil {
			return err
		}
		return m.probeStep(now)
	}
	if next.SLAAC.Address.IsValid() {
		next.SLAAC = SLAAC{}
		if err := m.publish(next); err != nil {
			return err
		}
	}
	if m.check(s.Address) == nil {
		m.pending.SLAAC = s
	}
	if !m.reserve() {
		m.pending.SLAAC = SLAAC{}
		if !m.reserve() {
			return m.conflict()
		}
	}
	m.probe = nil
	return m.probeStep(now)
}

// Deadline is the next probe, lease expiry or default-router expiry. A zero
// time means the monitor is idle.
func (m *Monitor) Deadline() time.Time {
	if m.closed {
		return time.Time{}
	}
	var next time.Time
	if m.probe != nil {
		next = m.probe.Deadline()
	}
	for _, l := range []Leases{m.active, m.pending} {
		next = earlier(next, l.DHCP.Expiry())
		next = earlier(next, l.SLAAC.NextChange())
	}
	return next
}

// Advance applies elapsed lifetimes and advances duplicate address detection
// without skipping probes on a late wakeup.
func (m *Monitor) Advance(now time.Time) error {
	if m.closed {
		return net.ErrClosed
	}
	pending := m.pending.At(now)
	if pending.DHCP != m.pending.DHCP || pending.SLAAC.Address != m.pending.SLAAC.Address {
		m.probe = nil
	}
	pendingChanged := pending != m.pending
	m.pending = pending
	if next := m.active.At(now); next != m.active || pendingChanged {
		if err := m.publish(next); err != nil {
			return err
		}
	}
	return m.probeStep(now)
}

func (m *Monitor) probeStep(now time.Time) error {
	if m.pending == (Leases{}) {
		m.probe = nil
		return nil
	}
	if m.probe == nil {
		var err error
		m.probe, err = m.cfg.Probes.Start(now, m.cfg.Port, m.cfg.MAC, m.pending.addresses(nil))
		if err != nil {
			m.Close()
		}
		return err
	}
	done, err := m.probe.Advance(now)
	if err != nil {
		m.Close()
		return err
	}
	if !done {
		return nil
	}
	next := m.active
	if m.pending.DHCP != nil {
		next.DHCP = m.pending.DHCP
	}
	if m.pending.SLAAC.Address.IsValid() {
		next.SLAAC = m.pending.SLAAC
	}
	m.probe, m.pending = nil, Leases{}
	return m.publish(next)
}

// Neighbor processes a parsed neighbor frame from the port. It reports
// whether a conflict consumed the frame. A conflict on a static address
// returns ErrConflict.
func (m *Monitor) Neighbor(now time.Time, n pkt.Neighbor) (bool, error) {
	if m.closed {
		return false, net.ErrClosed
	}
	if l := m.pending.DHCP; l != nil && n.Conflicts(l.Addr.Addr()) {
		m.finish(l, pkt.LeaseDecline)
		m.pending.DHCP, m.probe = nil, nil
		if !m.reserve() {
			return true, m.conflict()
		}
		return true, m.probeStep(now)
	}
	if a := m.pending.SLAAC.Address; a.IsValid() && n.Conflicts(a.Addr()) {
		m.pending.SLAAC, m.probe = SLAAC{}, nil
		if !m.reserve() {
			return true, m.conflict()
		}
		return true, m.probeStep(now)
	}
	next := m.active
	switch {
	case next.DHCP != nil && n.Sender == next.DHCP.Addr.Addr():
		m.finish(next.DHCP, pkt.LeaseDecline)
		next.DHCP = nil
	case next.SLAAC.Address.IsValid() && n.Sender == next.SLAAC.Address.Addr():
		next.SLAAC = SLAAC{}
	default:
		if slices.ContainsFunc(m.static, func(p netip.Prefix) bool { return p.Addr() == n.Sender }) {
			return true, ErrConflict
		}
		return false, nil
	}
	return true, m.publish(next)
}

// Close releases pending and active DHCP leases and clears the port's
// reservations. It is safe to repeat.
func (m *Monitor) Close() {
	if m.closed {
		return
	}
	m.closed = true
	m.finish(m.pending.DHCP, pkt.LeaseRelease)
	m.finish(m.active.DHCP, pkt.LeaseRelease)
	if m.cfg.OnReserve != nil {
		m.cfg.OnReserve(nil)
	}
	m.active, m.pending, m.probe = Leases{}, Leases{}, nil
}
