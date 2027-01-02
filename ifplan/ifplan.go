// Package ifplan reconciles the addresses and routes owned by a driver
// on one interface and verifies the result independently for each IP family.
package ifplan

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/prefixes"
)

// Ops are the system operations on one interface. AddAddr of an address
// already there returns fs.ErrExist; AddRoute of a prefix already routed anywhere
// fails (routes are exclusive: never shadow or replace another route). Only
// multicast destinations may be routed on other interfaces too, on Windows,
// Linux and macOS.
type Ops interface {
	AddAddr(a netip.Prefix) error
	DelAddr(a netip.Prefix) error
	AddRoute(r tunx.Route) error
	DelRoute(r tunx.Route) error
	// Inspect reads this interface's addresses and direct routes. Address
	// values say whether the address is preferred and DAD has completed.
	Inspect() (Observed, error)
}

// Observed holds a single readback of one interface.
type Observed struct {
	Addresses map[netip.Prefix]bool
	Routes    map[tunx.Route]bool
}

// State is what was set on the interface. The zero value is empty.
type State struct {
	closed, dnsDirty bool
	version          uint64
	sources          map[string]tunx.Plan
	dns              []netip.Addr
	mu               sync.Mutex
	addrs            []netip.Prefix
	routes           []tunx.Route
}

// Owned returns exactly the entries this driver still owns, including a
// partial installation or a failed deletion awaiting retry.
func (s *State) Owned() (addrs, routes []netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.routes {
		routes = append(routes, r.Dst)
	}
	return slices.Clone(s.addrs), routes
}

// Set makes addrs and routes exactly what is set through o: new ones are
// added (a failing one is reported and not recorded, the others still
// apply), ones set before and no longer wanted are removed (routes first,
// then addresses).
func (s *State) Set(o Ops, version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return tunx.Applied{}, net.ErrClosed
	}
	if version == 0 || version < s.version {
		return tunx.Applied{}, tunx.ErrStaleVersion
	}
	if len(s.sources) != 0 || s.dnsDirty {
		return tunx.Applied{}, errors.New("tunx: withdraw active sources with Switch before Configure")
	}
	if err := prefixes.Validate(addrs); err != nil {
		return tunx.Applied{}, err
	}
	routes, err := NormalizeRoutes(routes)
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
	// A source change and its old route have the same destination key.
	// Delete only our old entry before the exclusive add.
	deleteRoute := func(r tunx.Route) {
		changed = true
		if err := o.DelRoute(r); err != nil {
			record(&errs, r.Dst, err)
		}
	}
	destinations := make(map[netip.Prefix]tunx.Route, len(routes))
	for _, r := range routes {
		destinations[r.Dst] = r
	}
	for _, r := range s.routes {
		if want, ok := destinations[r.Dst]; ok && want != r {
			deleteRoute(r)
		}
	}
	for _, r := range routes {
		if slices.Contains(s.routes, r) {
			continue
		}
		changed = true
		if err := o.AddRoute(r); err != nil {
			record(&errs, r.Dst, err)
		} else {
			s.routes = append(s.routes, r)
		}
	}
	for _, r := range s.routes {
		if _, ok := destinations[r.Dst]; !ok {
			deleteRoute(r)
		}
	}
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
	checkAddrs(&errs, addrs, s.addrs, after.Addresses)
	for _, r := range routes {
		if !slices.Contains(s.routes, r) {
			record(&errs, r.Dst, errors.New("route or preferred source not verified"))
		}
	}
	for _, r := range s.routes {
		if want, ok := destinations[r.Dst]; !ok || want != r {
			record(&errs, r.Dst, errors.New("route still present after removal"))
		}
	}
	var result tunx.Applied
	if errs[0] == nil {
		result.V4 = version
	}
	if errs[1] == nil {
		result.V6 = version
	}
	return result, errors.Join(errs[0], errs[1])
}

func present[T comparable](owned []T, found map[T]bool) []T {
	return slices.DeleteFunc(owned, func(p T) bool { _, ok := found[p]; return !ok })
}

func record(errs *[2]error, p netip.Prefix, err error) {
	i := 0
	if p.Addr().Is6() {
		i = 1
	}
	errs[i] = errors.Join(errs[i], fmt.Errorf("tunx: %s: %w", p, err))
}

func checkAddrs(errs *[2]error, wanted, owned []netip.Prefix, observed map[netip.Prefix]bool) {
	for _, p := range wanted {
		if !observed[p] {
			record(errs, p, errors.New("not ready on the requested interface"))
		}
	}
	for _, p := range owned {
		if !slices.Contains(wanted, p) {
			record(errs, p, errors.New("still present after removal"))
		}
	}
}

// OnLink adds the connected prefixes of addrs to routes without duplicating
// entries. Pass only addresses whose prefix the kernel does not install.
func OnLink(addrs []netip.Prefix, routes []tunx.Route) []tunx.Route {
	out := slices.Clone(routes)
	for _, a := range addrs {
		if a.Bits() >= a.Addr().BitLen() {
			continue
		}
		if p := a.Masked(); !slices.ContainsFunc(out, func(r tunx.Route) bool { return r.Dst.Masked() == p }) {
			out = append(out, tunx.Route{Dst: p})
		}
	}
	return out
}

// ReadConfig reports preferred addresses and currently verified owned routes.
func (s *State) ReadConfig(o Ops) (addrs []netip.Prefix, routes []tunx.Route, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, err := o.Inspect()
	if err != nil {
		return nil, nil, err
	}
	for p, preferred := range found.Addresses {
		if preferred {
			addrs = append(addrs, p)
		}
	}
	for _, r := range s.routes {
		if found.Routes[r] {
			routes = append(routes, r)
		}
	}
	return addrs, routes, nil
}

func validRoute(r tunx.Route) bool {
	return r.Dst.IsValid() && (!r.Src.IsValid() || (r.Src.Is4() == r.Dst.Addr().Is4() && validHost(r.Src)))
}

// NormalizeRoutes validates the plan before mutation. Equal duplicate routes
// are harmless; two requested sources for one destination are ambiguous.
func NormalizeRoutes(routes []tunx.Route) ([]tunx.Route, error) {
	var out []tunx.Route
	seen := make(map[netip.Prefix]netip.Addr, len(routes))
	for _, r := range routes {
		if !validRoute(r) {
			return nil, errors.New("tunx: invalid route destination or preferred source")
		}
		r.Dst = r.Dst.Masked()
		if src, ok := seen[r.Dst]; ok {
			if src != r.Src {
				return nil, fmt.Errorf("tunx: conflicting preferred sources for %s", r.Dst)
			}
			continue
		}
		seen[r.Dst] = r.Src
		out = append(out, r)
	}
	return out, nil
}

// CheckNoPreferredSource validates the capability of drivers with no
// per-route source support, before applying any part of the request.
func CheckNoPreferredSource(routes []tunx.Route) error {
	for _, r := range routes {
		if r.Src.IsValid() {
			return fmt.Errorf("tunx: preferred source for %s: %w", r.Dst, errors.ErrUnsupported)
		}
	}
	return nil
}
