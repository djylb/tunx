package rtnl

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/djylb/tunx"
)

// A policy route's identity includes its gateway. The router supplies
// snapshots already scoped to its table and egress interface.
type policyRoute struct {
	dst     netip.Prefix
	gateway netip.Addr
	src     netip.Addr
	throw   bool
}

type policyState struct {
	want, owned map[policyRoute]bool
}

type policySnapshot struct {
	routes map[policyRoute]bool
	local  []netip.Prefix
}

type policyOps struct {
	read   func() (policySnapshot, error)
	change func(p policyRoute, add bool) error
}

// apply reconciles one family. Remember a successful write immediately;
// release its ownership only after a snapshot shows that entry is gone.
func (s policyState) apply(v4 bool, ops policyOps, check *tunx.RouteCheck) error {
	before, readErr := ops.read()
	if readErr != nil {
		return readErr
	}
	var errs []error
	var installed []policyRoute
	// A failed removal counts only while the route is still there: the
	// kernel drops a device's routes with the device, racing the delete.
	removeErrs := make(map[policyRoute]error)
	changed := false
	for p := range s.owned {
		if p.dst.Addr().Is4() != v4 {
			continue
		}
		switch {
		case !before.routes[p]:
			delete(s.owned, p)
		case !s.want[p]:
			changed = true
			if err := ops.change(p, false); err != nil {
				removeErrs[p] = fmt.Errorf("tunx: remove %s: %w", p.dst, err)
			}
		}
	}
	for p := range s.want {
		if p.dst.Addr().Is4() != v4 || s.owned[p] {
			continue
		}
		changed = true
		if err := ops.change(p, true); err != nil {
			errs = append(errs, fmt.Errorf("tunx: install %s: %w", p.dst, err))
			continue
		}
		s.owned[p] = true
		installed = append(installed, p)
	}
	after := before
	if changed {
		var err error
		after, err = ops.read()
		if err != nil {
			for _, e := range removeErrs {
				errs = append(errs, e)
			}
			return errors.Join(errors.Join(errs...), err)
		}
	}
	for p, e := range removeErrs {
		if after.routes[p] {
			errs = append(errs, e)
		}
	}
	for p := range s.owned {
		if p.dst.Addr().Is4() != v4 {
			continue
		}
		if !after.routes[p] {
			delete(s.owned, p)
		} else if !s.want[p] {
			errs = append(errs, fmt.Errorf("tunx: route %s still present after removal", p.dst))
		}
	}
	for _, p := range installed {
		if after.routes[p] {
			check.Restored = append(check.Restored, p.dst)
		}
	}
	for p := range s.want {
		if p.dst.Addr().Is4() != v4 {
			continue
		}
		switch {
		case !s.owned[p]:
			errs = append(errs, fmt.Errorf("tunx: missing route %s via %s", p.dst, p.gateway))
		case p.throw:
			check.Throws = append(check.Throws, p.dst)
		default:
			check.Verified = append(check.Verified, tunx.Route{Dst: p.dst, Src: p.src})
		}
		if p.throw || p.dst.Bits() == 0 {
			continue
		}
		for _, l := range after.local {
			if p.dst.Overlaps(l) && !slices.Contains(check.Local, l) {
				check.Local = append(check.Local, l)
			}
		}
	}
	return errors.Join(errs...)
}
