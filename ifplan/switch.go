package ifplan

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/djylb/tunx"
)

// DNSOps reads and replaces the DNS servers on this interface only.
// SetDNS(nil) removes the server list. A write may fail after a partial
// update, for example when the system configures each family separately.
type DNSOps interface {
	DNS() ([]netip.Addr, error)
	SetDNS(servers []netip.Addr) error
}

// Switch reconciles a batch under the same ownership lock as Set. Only
// the named sources change. Supply nil for dns on devices without DNS.
func (s *State) Switch(o Ops, dns DNSOps, version uint64, plans ...tunx.Plan) (tunx.Applied, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return tunx.Applied{}, net.ErrClosed
	}
	if version <= s.version {
		return tunx.Applied{}, tunx.ErrStaleVersion
	}
	if len(plans) == 0 {
		return tunx.Applied{}, errors.New("tunx: missing switch source")
	}
	next, err := updateSources(s.sources, plans)
	if err != nil {
		return tunx.Applied{}, err
	}
	want, err := merge(next, s.addressSources())
	if err != nil {
		return tunx.Applied{}, err
	}
	before, err := o.Inspect()
	if err != nil {
		return tunx.Applied{}, &tunx.SwitchError{Operation: "inspect interface", Err: err}
	}
	s.addrs = present(s.addrs, before.Addresses)
	s.routes = present(s.routes, before.Routes)
	tx := transaction{ops: o, dns: dns, state: s}
	if len(want.DNS)+len(s.dns) > 0 || s.dnsDirty {
		if dns == nil {
			return tunx.Applied{}, &tunx.SwitchError{Operation: "DNS", Err: errors.ErrUnsupported}
		}
		tx.checkDNS = true
		tx.oldDNS, err = dns.DNS()
		if err != nil {
			return tunx.Applied{}, &tunx.SwitchError{Operation: "read DNS", Err: err}
		}
		if !s.dnsDirty && len(tx.oldDNS) > 0 && !slices.Equal(tx.oldDNS, s.dns) {
			return tunx.Applied{}, &tunx.SwitchError{Operation: "read DNS", Err: errors.New("servers managed outside tunx")}
		}
	}
	old := tunx.Plan{Addresses: slices.Clone(s.addrs), Routes: slices.Clone(s.routes), DNS: tx.oldDNS}
	if failure := tx.apply(before, want, old); failure != nil {
		failure.Rollback = tx.rollback(old)
		return tunx.Applied{}, failure
	}
	s.sources, s.version, s.dns, s.dnsDirty = next, version, want.DNS, false
	return tunx.Applied{V4: version, V6: version}, nil
}

// Close prevents further configuration and releases owned resolver state
// before the driver destroys the interface and its addresses and routes.
func (s *State) Close(dns DNSOps) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if len(s.dns) == 0 && !s.dnsDirty {
		return nil
	}
	if dns == nil {
		return errors.ErrUnsupported
	}
	if !s.dnsDirty {
		if err := verifyDNS(dns, s.dns); err != nil {
			return err
		}
	}
	if err := dns.SetDNS(nil); err != nil {
		return fmt.Errorf("tunx: clear DNS: %w", err)
	}
	return verifyDNS(dns, nil)
}

type transaction struct {
	ops      Ops
	dns      DNSOps
	state    *State
	undo     []func() error
	oldDNS   []netip.Addr
	checkDNS bool
}

func (tx *transaction) rollback(old tunx.Plan) error {
	if len(tx.undo) == 0 {
		return nil
	}
	s := tx.state
	// The request can also contain borrowed addresses or a failed exclusive
	// add. Only check removals for entries actually acquired.
	staged := tunx.Plan{Addresses: slices.Clone(s.addrs), Routes: slices.Clone(s.routes)}
	var err error
	for _, undo := range slices.Backward(tx.undo) {
		err = errors.Join(err, undo())
	}
	if tx.checkDNS {
		if dnsErr := verifyDNS(tx.dns, old.DNS); dnsErr != nil {
			s.dnsDirty = true
			err = errors.Join(err, dnsErr)
		}
	}
	found, readErr := tx.ops.Inspect()
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	// An ACK and the readback can disagree. Keep ownership of surviving
	// items even when an inverse failed, in the original order.
	s.addrs = restored(old.Addresses, staged.Addresses, found.Addresses)
	s.routes = restored(old.Routes, staged.Routes, found.Routes)
	return errors.Join(err, verifyInterface(old, staged, found))
}

func restored[T comparable](old, staged []T, found map[T]bool) []T {
	owned := present(slices.Clone(old), found)
	for _, v := range staged {
		if _, ok := found[v]; ok && !slices.Contains(old, v) {
			owned = append(owned, v)
		}
	}
	return owned
}

// Track successful native calls immediately, including inverses. If an
// inverse fails, ownership of remaining entries survives for the next diff.
func edit[T comparable](tx *transaction, kind string, owned *[]T, item T, add bool, create, remove func(T) error) *tunx.SwitchError {
	change := func(adding bool) error {
		if adding {
			if err := create(item); err != nil {
				return err
			}
			*owned = append(*owned, item)
		} else {
			if err := remove(item); err != nil {
				return err
			}
			*owned = slices.DeleteFunc(*owned, func(v T) bool { return v == item })
		}
		return nil
	}
	op, inverse := "add ", "remove "
	if !add {
		op, inverse = inverse, op
	}
	label := fmt.Sprintf("%s %v", kind, item)
	if err := change(add); err != nil {
		return &tunx.SwitchError{Operation: op + label, Err: err}
	}
	tx.undo = append(tx.undo, func() error {
		if err := change(!add); err != nil {
			return fmt.Errorf("%s%s: %w", inverse, label, err)
		}
		return nil
	})
	return nil
}

// A native replacement avoids withdrawing an owned destination when
// only its preferred source changes.
type routeReplacer interface {
	ReplaceRoute(r tunx.Route) error
}

func (tx *transaction) replace(o routeReplacer, old, next tunx.Route) *tunx.SwitchError {
	i := slices.Index(tx.state.routes, old)
	if err := o.ReplaceRoute(next); err != nil {
		return &tunx.SwitchError{Operation: fmt.Sprintf("replace route %v", next), Err: err}
	}
	tx.state.routes[i] = next
	tx.undo = append(tx.undo, func() error {
		if err := o.ReplaceRoute(old); err != nil {
			return fmt.Errorf("restore route %v: %w", old, err)
		}
		tx.state.routes[slices.Index(tx.state.routes, next)] = old
		return nil
	})
	return nil
}

func (tx *transaction) apply(before Observed, want, old tunx.Plan) *tunx.SwitchError {
	s, o := tx.state, tx.ops
	for _, a := range want.Addresses {
		if ready, exists := before.Addresses[a]; exists {
			if !ready {
				return &tunx.SwitchError{Operation: "verify address " + a.String(), Err: errors.New("address not ready")}
			}
			continue
		}
		if err := edit(tx, "address", &s.addrs, a, true, o.AddAddr, o.DelAddr); err != nil {
			return err
		}
	}
	byDst := make(map[netip.Prefix]tunx.Route, len(old.Routes))
	for _, r := range old.Routes {
		byDst[r.Dst] = r
	}
	changeRoute := func(r tunx.Route, add bool) *tunx.SwitchError {
		return edit(tx, "route", &s.routes, r, add, o.AddRoute, o.DelRoute)
	}
	// Install independent routes before handling exclusive same-key changes.
	for _, r := range want.Routes {
		if _, exists := byDst[r.Dst]; !exists {
			if err := changeRoute(r, true); err != nil {
				return err
			}
		}
	}
	for _, r := range want.Routes {
		if prior, exists := byDst[r.Dst]; exists && prior != r {
			if replacer, ok := o.(routeReplacer); ok {
				if err := tx.replace(replacer, prior, r); err != nil {
					return err
				}
			} else {
				if err := changeRoute(prior, false); err != nil {
					return err
				}
				if err := changeRoute(r, true); err != nil {
					return err
				}
			}
		}
		delete(byDst, r.Dst)
	}
	// Check the new paths before publishing DNS or withdrawing old paths.
	if len(tx.undo) > 0 {
		if err := tx.verifyPaths(want, tunx.Plan{}); err != nil {
			return &tunx.SwitchError{Operation: "verify additions", Err: err}
		}
	}
	if !slices.Equal(tx.oldDNS, want.DNS) {
		// A multi-family write may change state even when it returns an error.
		tx.undo = append(tx.undo, func() error {
			if err := tx.dns.SetDNS(tx.oldDNS); err != nil {
				s.dnsDirty = true
				return fmt.Errorf("restore DNS: %w", err)
			}
			return nil
		})
		if err := tx.dns.SetDNS(want.DNS); err != nil {
			return &tunx.SwitchError{Operation: "set DNS", Err: err}
		}
		if err := verifyDNS(tx.dns, want.DNS); err != nil {
			return &tunx.SwitchError{Operation: "verify DNS", Err: err}
		}
	}
	for _, r := range old.Routes {
		if _, obsolete := byDst[r.Dst]; obsolete {
			if err := changeRoute(r, false); err != nil {
				return err
			}
		}
	}
	for _, a := range old.Addresses {
		if !slices.Contains(want.Addresses, a) {
			if err := edit(tx, "address", &s.addrs, a, false, o.AddAddr, o.DelAddr); err != nil {
				return err
			}
		}
	}
	if err := tx.verifyPaths(want, old); err != nil {
		return &tunx.SwitchError{Operation: "verify interface", Err: err}
	}
	if tx.checkDNS {
		if err := verifyDNS(tx.dns, want.DNS); err != nil {
			return &tunx.SwitchError{Operation: "verify DNS", Err: err}
		}
	}
	return nil
}

func verifyDNS(dns DNSOps, want []netip.Addr) error {
	got, err := dns.DNS()
	if err != nil {
		return fmt.Errorf("read DNS: %w", err)
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("DNS: got %v, want %v", got, want)
	}
	return nil
}

func verifyItems[T comparable](kind string, want, prior []T, found map[T]bool) error {
	keep := make(map[T]bool, len(want))
	for _, v := range want {
		keep[v] = true
		if !found[v] {
			return fmt.Errorf("%s %v missing or not ready", kind, v)
		}
	}
	for _, v := range prior {
		if _, ok := found[v]; ok && !keep[v] {
			return fmt.Errorf("%s %v still present", kind, v)
		}
	}
	return nil
}

func (tx *transaction) verifyPaths(want, prior tunx.Plan) error {
	found, err := tx.ops.Inspect()
	if err != nil {
		return err
	}
	return verifyInterface(want, prior, found)
}

func verifyInterface(want, prior tunx.Plan, found Observed) error {
	return errors.Join(verifyItems("address", want.Addresses, prior.Addresses, found.Addresses),
		verifyItems("route", want.Routes, prior.Routes, found.Routes))
}
