package rtnl

import (
	"errors"
	"maps"
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
)

func TestGatewayReadbackAndRemoval(t *testing.T) {
	dst := netip.MustParsePrefix("2001:db8::/64")
	old := policyRoute{dst: dst, gateway: netip.MustParseAddr("fe80::1")}
	next := policyRoute{dst: dst, gateway: netip.MustParseAddr("fe80::2")}
	actual := map[policyRoute]bool{old: true}
	s := policyState{want: map[policyRoute]bool{next: true}, owned: maps.Clone(actual)}
	failDelete := true
	wrongAck := false
	ops := policyOps{
		read: func() (policySnapshot, error) { return policySnapshot{routes: maps.Clone(actual)}, nil },
		change: func(p policyRoute, add bool) error {
			if !add {
				if failDelete {
					return errors.New("busy")
				}
				delete(actual, p)
			} else {
				if actual[old] {
					return errors.New("previous gateway still installed")
				}
				if wrongAck {
					actual[old] = true
				} else {
					actual[p] = true
				}
			}
			return nil
		},
	}
	var c tunx.RouteCheck
	if err := s.apply(false, ops, &c); err == nil || !s.owned[old] || s.owned[next] {
		t.Fatalf("failed removal: %v, owned %v", err, s.owned)
	}
	failDelete, wrongAck = false, true
	if err := s.apply(false, ops, &c); err == nil || s.owned[next] || len(c.Restored) != 0 {
		t.Fatalf("ACK of wrong gateway: %v, owned %v", err, s.owned)
	}
	delete(actual, old)
	wrongAck = false
	if err := s.apply(false, ops, &c); err != nil || !s.owned[next] || !actual[next] {
		t.Fatalf("retry: %v, owned %v, actual %v", err, s.owned, actual)
	}
}

// A removal that fails because the kernel already dropped the route
// (with its device) is not an error once readback shows it gone.
func TestRemovalRacingDeviceEnd(t *testing.T) {
	gone := policyRoute{dst: netip.MustParsePrefix("10.60.0.0/16")}
	actual := map[policyRoute]bool{gone: true}
	s := policyState{want: map[policyRoute]bool{}, owned: maps.Clone(actual)}
	ops := policyOps{
		read: func() (policySnapshot, error) { return policySnapshot{routes: maps.Clone(actual)}, nil },
		change: func(p policyRoute, add bool) error {
			delete(actual, p) // the device went away first
			return errors.New("no such process")
		},
	}
	var c tunx.RouteCheck
	if err := s.apply(true, ops, &c); err != nil || len(s.owned) != 0 {
		t.Fatalf("raced removal: %v, owned %v", err, s.owned)
	}
}
