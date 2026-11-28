package lanlease

import (
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/tunx/pkt"
)

// ProbeOptions controls duplicate address detection. Zero values send three
// solicitations at one-second intervals.
type ProbeOptions struct {
	// Count is the number of probe rounds; zero means three.
	Count int
	// Interval separates rounds and is the final quiet period; zero means one second.
	Interval time.Duration
}

func (o ProbeOptions) valid() bool { return o.Count >= 0 && o.Interval >= 0 }

// Probe drives ARP and IPv6 DAD in the caller's packet loop. The caller must
// serialize calls and discard the probe if the candidate addresses change.
type Probe struct {
	port      io.Writer
	addresses []netip.Prefix
	due       time.Time
	err       error
	opts      ProbeOptions
	sent      int
	mac       pkt.MAC
}

// Start sends the first round of probes for addresses on port, which writes
// whole Ethernet frames. Listen for conflicts through the final quiet interval.
func (o ProbeOptions) Start(now time.Time, port io.Writer, mac pkt.MAC, addresses []netip.Prefix) (*Probe, error) {
	if port == nil || !o.valid() || !unicastMAC(mac) {
		return nil, ErrInvalid
	}
	for _, a := range addresses {
		if !validPrefix(a) {
			return nil, ErrInvalid
		}
	}
	if o.Count == 0 {
		o.Count = 3
	}
	if o.Interval == 0 {
		o.Interval = time.Second
	}
	p := &Probe{port: port, addresses: slices.Clone(addresses), due: now, opts: o, mac: mac}
	if _, err := p.Advance(now); err != nil {
		return nil, err
	}
	return p, nil
}

// Deadline returns the time of the next required call to Advance.
func (p *Probe) Deadline() time.Time { return p.due }

// Observe consumes a frame from the port. A conflict permanently invalidates
// the probe and returns the conflicting address.
func (p *Probe) Observe(frame []byte) netip.Addr {
	n, ok := pkt.ParseNeighbor(frame)
	if !ok {
		return netip.Addr{}
	}
	for _, a := range p.addresses {
		if n.Conflicts(a.Addr()) {
			p.err = ErrConflict
			return a.Addr()
		}
	}
	return netip.Addr{}
}

// Advance sends at most one round, even after a delayed wakeup. It reports
// success only after a full quiet interval following the final round, and
// ErrConflict after a conflict.
func (p *Probe) Advance(now time.Time) (bool, error) {
	if p.err != nil {
		return false, p.err
	}
	if now.Before(p.due) {
		return false, nil
	}
	if p.sent == p.opts.Count || len(p.addresses) == 0 {
		return true, nil
	}
	for _, a := range p.addresses {
		src := netip.IPv6Unspecified()
		if a.Addr().Is4() {
			src = netip.IPv4Unspecified()
		}
		frame := pkt.NeighborQuery(p.mac, src, a.Addr())
		n, err := p.port.Write(frame)
		if err == nil && n != len(frame) {
			err = io.ErrShortWrite
		}
		if err != nil {
			p.err = err
			return false, err
		}
	}
	p.sent++
	p.due = now.Add(p.opts.Interval)
	return false, nil
}
