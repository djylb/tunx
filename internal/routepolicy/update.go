// Package routepolicy coordinates changes under the driver's claim lock.
package routepolicy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/djylb/tunx"
)

// State is the live plan used by routers, guards and their repair paths.
type State struct {
	tunx.RoutePolicy
	Pending bool // keep the transition guard until all routes are verified
}

// Ops act on the whole claim. Routes reads the current plan from State.
type Ops struct {
	Tighten func() error
	Routes  func() error
	Permit  func([]netip.AddrPort) error
	Finish  func() error
	// Listen puts the listeners and local networks of State into force, without
	// the listeners in closed. Nil where neither needs permission.
	Listen func(closed []tunx.Listener) error
}

// Update holds the stricter guard across both families and all routers.
// A retry must reconcile even if the desired plan already matches.
func (s *State) Update(next tunx.RoutePolicy, ops Ops) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if err := s.listen(next, ops); err != nil {
		return err
	}
	local := s.Pending || s.TunnelLocal != next.TunnelLocal
	peers := !slices.Equal(s.TransportPeers, next.TransportPeers)
	if !local && !peers {
		return nil
	}
	if local {
		s.Pending = true
		if err := ops.Tighten(); err != nil {
			return secureAfterFailure(ops, err)
		}
		s.TunnelLocal = next.TunnelLocal
	}
	var err error
	if peers {
		err = s.changePeers(slices.Clone(next.TransportPeers), ops)
	} else {
		err = ops.Routes()
	}
	if !local {
		return err
	}
	if err == nil {
		err = ops.Finish()
		if err == nil {
			s.Pending = false
			return nil
		}
		return secureAfterFailure(ops, err)
	}
	return fmt.Errorf("tunx: policy change incomplete, strict guard retained: %w", err)
}

func (s *State) listen(next tunx.RoutePolicy, ops Ops) error {
	old, networks := s.Listeners, s.LocalNetworks
	if slices.Equal(old, next.Listeners) && slices.Equal(networks, next.LocalNetworks) {
		return nil
	}
	s.Listeners, s.LocalNetworks = slices.Clone(next.Listeners), slices.Clone(next.LocalNetworks)
	if ops.Listen == nil {
		return nil
	}
	closed := slices.DeleteFunc(slices.Clone(old), func(l tunx.Listener) bool { return slices.Contains(next.Listeners, l) })
	if err := ops.Listen(closed); err != nil {
		s.Listeners, s.LocalNetworks = old, networks
		return err
	}
	return nil
}

// Either guard operation can fail after a partial commit. Compensate
// towards the closed state without continuing the route update.
func secureAfterFailure(ops Ops, cause error) error {
	if err := ops.Tighten(); err != nil {
		return errors.Join(cause, fmt.Errorf("tunx: cannot confirm strict guard: %w", err))
	}
	return fmt.Errorf("tunx: policy change incomplete, strict guard restored: %w", cause)
}

// Keep both sets of host routes until the guard switches permissions.
func (s *State) changePeers(next []netip.AddrPort, ops Ops) error {
	old := s.TransportPeers
	staged := slices.Concat(old, next)
	routes := func(list []netip.AddrPort) error {
		s.TransportPeers = list
		return ops.Routes()
	}
	if err := routes(staged); err != nil {
		return errors.Join(err, routes(old))
	}
	if err := ops.Permit(next); err != nil {
		return errors.Join(err, ops.Permit(old), routes(old))
	}
	if err := routes(next); err != nil {
		return errors.Join(err, routes(staged), ops.Permit(old), routes(old))
	}
	return nil
}
