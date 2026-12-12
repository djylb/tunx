package lanlease

import (
	"iter"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/tunx/pkt"
)

// RATracker follows one default router and all advertised prefixes on a
// link where the host configures its own addresses. The zero value is ready
// to use. Serialize all access and do not copy a tracker after first use.
type RATracker struct {
	router      netip.Addr
	routerUntil time.Time
	prefixes    map[netip.Prefix]PrefixLifetime
	observed    map[netip.Prefix]bool
}

// PrefixLifetime holds absolute deadlines from prefix information options.
// PreferredUntil and ValidUntil apply to autonomous /64s. OnLinkUntil is
// independent. Each lifetime is active only while its deadline is after now.
// A zero field means the corresponding lifetime has never been advertised.
type PrefixLifetime struct {
	PreferredUntil time.Time
	ValidUntil     time.Time
	OnLinkUntil    time.Time
}

// Router returns the selected router and its deadline. Check the address
// and deadline before use, as the router may have expired since Advance.
func (r *RATracker) Router() (netip.Addr, time.Time) {
	return r.router, r.routerUntil
}

// HasPrefixes reports whether any prefixes still need address observations.
func (r *RATracker) HasPrefixes() bool { return len(r.prefixes) != 0 }

// Prefix looks up an exact advertised prefix, including retained withdrawals.
func (r *RATracker) Prefix(p netip.Prefix) (PrefixLifetime, bool) {
	l, ok := r.prefixes[p]
	return l, ok
}

// Observed iterates over the recorded addresses and their preferred status.
// Finish iteration before the next Record call.
func (r *RATracker) Observed() iter.Seq2[netip.Prefix, bool] {
	return maps.All(r.observed)
}

// Learn applies a verified router advertisement. routerChanged reports a
// change of address. Recompute the next deadline even on a refresh.
// restarted lists autonomous /64s starting a lifetime after absence or
// expiry, or withdrawn with a zero valid lifetime. Discard prior state for
// each such prefix; a prefix whose ValidUntil is still after now (see
// Prefix) began a new lifetime, a withdrawn one did not.
func (r *RATracker) Learn(now time.Time, ra pkt.RouterAdvertisement) (routerChanged bool, restarted []netip.Prefix) {
	old := r.router
	if ra.Router == old || ra.Lifetime > 0 && (!old.IsValid() || !r.routerUntil.After(now)) {
		r.routerUntil = now.Add(ra.Lifetime)
		if ra.Lifetime == 0 {
			r.router = netip.Addr{}
		} else {
			r.router = ra.Router
		}
	}
	for _, p := range ra.Prefixes {
		autonomous := p.Autonomous && p.Prefix.Bits() == slaacBits
		if !autonomous && !p.OnLink {
			continue
		}
		if r.prefixes == nil {
			r.prefixes = make(map[netip.Prefix]PrefixLifetime)
		}
		l := r.prefixes[p.Prefix]
		if p.OnLink {
			l.OnLinkUntil = now.Add(p.Valid)
		}
		if autonomous {
			if !l.ValidUntil.After(now) || p.Valid == 0 {
				restarted = append(restarted, p.Prefix)
			}
			l.PreferredUntil, l.ValidUntil = now.Add(p.Preferred), now.Add(p.Valid)
		}
		r.prefixes[p.Prefix] = l
	}
	return old != r.router, restarted
}

// Advance expires the router and returns the earliest future transition,
// or zero if none remains. If the caller can observe addresses, retry in
// one second while a preferred prefix lacks a preferred address (DAD).
func (r *RATracker) Advance(now time.Time, canObserve bool) time.Time {
	var next time.Time
	schedule := func(at time.Time) {
		if at.After(now) {
			next = earlier(next, at)
		}
	}
	if r.router.IsValid() {
		if r.routerUntil.After(now) {
			next = r.routerUntil
		} else {
			r.router = netip.Addr{}
		}
	}
	for p, l := range r.prefixes {
		if canObserve && l.PreferredUntil.After(now) && !r.hasAddressIn(p, true) {
			schedule(now.Add(time.Second))
		}
		schedule(l.OnLinkUntil)
		schedule(l.PreferredUntil)
		schedule(l.ValidUntil)
	}
	return next
}

// Record takes ownership of the host's address states (true for preferred).
// On error it keeps the last addresses and marks them all non-preferred.
// It returns the prefixes forgotten after both lifetimes expire and the
// host no longer lists any matching address, even a deprecated one.
func (r *RATracker) Record(now time.Time, states map[netip.Prefix]bool, err error) (removed []netip.Prefix) {
	if !r.HasPrefixes() {
		return nil
	}
	if err != nil {
		for a := range r.observed {
			r.observed[a] = false
		}
		return nil
	}
	r.observed = states
	for p, l := range r.prefixes {
		if !l.OnLinkUntil.After(now) && !l.ValidUntil.After(now) && !r.hasAddressIn(p, false) {
			delete(r.prefixes, p)
			removed = append(removed, p)
		}
	}
	return removed
}

func (r *RATracker) hasAddressIn(p netip.Prefix, preferredOnly bool) bool {
	for addr, preferred := range r.observed {
		if (!preferredOnly || preferred) && p.Contains(addr.Addr()) {
			return true
		}
	}
	return false
}

// OnLink appends live on-link prefixes missing from routes in prefix order.
// It preserves the order and backing array of the supplied routes.
func (r *RATracker) OnLink(now time.Time, routes []netip.Prefix) []netip.Prefix {
	if !r.HasPrefixes() {
		return routes
	}
	var extra []netip.Prefix
	for p, l := range r.prefixes {
		if l.OnLinkUntil.After(now) && !slices.Contains(routes, p) {
			extra = append(extra, p)
		}
	}
	slices.SortFunc(extra, netip.Prefix.Compare)
	return append(slices.Clip(routes), extra...)
}
