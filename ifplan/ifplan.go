// Package ifplan reconciles the addresses and routes owned by a driver
// on one interface and verifies the result independently for each IP family.
package ifplan

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"sync"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/prefixes"
)

// Ops are the system operations on one interface. AddAddr of an address
// already there returns fs.ErrExist; AddRoute of a prefix already routed anywhere
// fails (routes are exclusive: never shadow or replace another route).
type Ops interface {
	AddAddr(a netip.Prefix) error
	DelAddr(a netip.Prefix) error
	AddRoute(r netip.Prefix) error
	DelRoute(r netip.Prefix) error
	// Inspect reads this interface's addresses and direct routes. Address
	// values say whether the address is preferred and DAD has completed.
	Inspect() (Observed, error)
}

// Observed holds a single readback of one interface.
type Observed struct {
	Addresses map[netip.Prefix]bool
	Routes    map[netip.Prefix]bool
}

// State is what was set on the interface. The zero value is empty.
type State struct {
	version uint64
	mu      sync.Mutex
	addrs   []netip.Prefix
	routes  []netip.Prefix
}

// Owned returns exactly the entries this driver still owns, including a
// partial installation or a failed deletion awaiting retry.
func (s *State) Owned() (addrs, routes []netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.addrs), slices.Clone(s.routes)
}

// Set makes addrs and routes exactly what is set through o: new ones are
// added (a failing one is reported and not recorded, the others still
// apply), ones set before and no longer wanted are removed (routes first,
// then addresses).
func (s *State) Set(o Ops, version uint64, addrs, routes []netip.Prefix) (tunx.Applied, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version == 0 || version < s.version {
		return tunx.Applied{}, tunx.ErrStaleVersion
	}
	if err := prefixes.Validate(addrs); err != nil {
		return tunx.Applied{}, err
	}
	routes, err := prefixes.Networks(routes)
	if err != nil {
		return tunx.Applied{}, err
	}
	s.version = version
	before, readErr := o.Inspect()
	if readErr != nil {
		return tunx.Applied{}, readErr
	}
	// Forget vanished entries before diffing, so a later Set can restore
	// an externally removed route. Never claim a route whose add failed.
	s.addrs = present(s.addrs, before.Addresses)
	s.routes = present(s.routes, before.Routes)
	var errs [2]error
	changed := false
	add := func(owned *[]netip.Prefix, want []netip.Prefix, fn func(netip.Prefix) error, observedAddrs map[netip.Prefix]bool) {
		for _, p := range want {
			if _, exists := observedAddrs[p]; exists || slices.Contains(*owned, p) {
				continue
			}
			changed = true
			if err := fn(p); err != nil {
				if observedAddrs != nil && errors.Is(err, fs.ErrExist) {
					continue
				}
				record(&errs, p, err)
				continue
			}
			*owned = append(*owned, p)
		}
	}
	remove := func(owned, want []netip.Prefix, fn func(netip.Prefix) error) {
		for _, p := range owned {
			if !slices.Contains(want, p) {
				changed = true
				if err := fn(p); err != nil {
					record(&errs, p, err)
				}
			}
		}
	}
	add(&s.addrs, addrs, o.AddAddr, before.Addresses)
	add(&s.routes, routes, o.AddRoute, nil)
	remove(s.routes, routes, o.DelRoute)
	remove(s.addrs, addrs, o.DelAddr)
	after := before
	if changed {
		var err error
		after, err = o.Inspect()
		if err != nil {
			return tunx.Applied{}, errors.Join(errs[0], errs[1], err)
		}
	}
	// Only actual disappearance releases ownership. This also covers a
	// successful system call followed by a conflicting readback.
	s.routes = present(s.routes, after.Routes)
	s.addrs = present(s.addrs, after.Addresses)
	check(&errs, addrs, s.addrs, after.Addresses, false)
	check(&errs, routes, s.routes, after.Routes, true)
	var result tunx.Applied
	if errs[0] == nil {
		result.V4 = version
	}
	if errs[1] == nil {
		result.V6 = version
	}
	return result, errors.Join(errs[0], errs[1])
}

func present(owned []netip.Prefix, found map[netip.Prefix]bool) []netip.Prefix {
	return slices.DeleteFunc(owned, func(p netip.Prefix) bool { _, ok := found[p]; return !ok })
}

func record(errs *[2]error, p netip.Prefix, err error) {
	i := 0
	if p.Addr().Is6() {
		i = 1
	}
	errs[i] = errors.Join(errs[i], fmt.Errorf("tunx: %s: %w", p, err))
}

func check(errs *[2]error, wanted, owned []netip.Prefix, observed map[netip.Prefix]bool, exclusive bool) {
	for _, p := range wanted {
		if !observed[p] || exclusive && !slices.Contains(owned, p) {
			record(errs, p, errors.New("not ready on the requested interface"))
		}
	}
	for _, p := range owned {
		if !slices.Contains(wanted, p) {
			record(errs, p, errors.New("still present after removal"))
		}
	}
}

// OnLink is routes plus the on-link prefix of every address shorter than
// a host prefix, deduplicated, for systems that do not derive that route
// from the address themselves (a point-to-point utun): the result is what
// Linux and Windows end up with for the same addresses and routes.
func OnLink(addrs, routes []netip.Prefix) []netip.Prefix {
	out := slices.Clone(routes)
	for _, a := range addrs {
		if a.Bits() >= a.Addr().BitLen() {
			continue
		}
		if p := a.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
