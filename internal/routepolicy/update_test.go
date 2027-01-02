package routepolicy

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/djylb/tunx"
)

func TestCombinedUpdate(t *testing.T) {
	old := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	next := netip.AddrPortFrom(old.Addr(), 2)
	want := []string{"close", "stage", "permit", "withdraw", "open"}
	fault := errors.New("injected")
	for _, local := range []bool{true, false} {
		for fail := -1; fail < len(want); fail++ {
			s := State{TunnelLocal: !local, TransportPeers: []netip.AddrPort{old}}
			update := tunx.RoutePolicy{TunnelLocal: local, TransportPeers: []netip.AddrPort{next}}
			var log []string
			step := func(name string) error {
				log = append(log, name)
				if len(log)-1 == fail {
					return fault
				}
				return nil
			}
			ops := Ops{
				Tighten: func() error { return step("close") },
				Routes: func() error {
					if !s.Pending || s.TunnelLocal != local {
						t.Fatal("routes outside guarded update")
					}
					switch {
					case slices.Equal(s.TransportPeers, []netip.AddrPort{old, next}):
						return step("stage")
					case slices.Equal(s.TransportPeers, []netip.AddrPort{old}):
						return step("restore")
					default:
						return step("withdraw")
					}
				},
				Permit: func([]netip.AddrPort) error { return step("permit") },
				Finish: func() error { return step("open") },
			}
			err := s.Update(update, ops)
			if fail >= 0 {
				if !errors.Is(err, fault) || !s.Pending || !slices.Equal(log[:fail+1], want[:fail+1]) {
					t.Fatalf("step %d: %v, %v", fail, log, err)
				}
				if fail < len(want)-1 && (!slices.Equal(s.TransportPeers, []netip.AddrPort{old}) || slices.Contains(log, "open")) {
					t.Fatal("lost old peers or opened guard", log)
				}
				err = s.Update(update, ops)
			} else if !slices.Equal(log, want) {
				t.Fatal(log)
			}
			if err != nil || s.Pending || s.TunnelLocal != local || !slices.Equal(s.TransportPeers, update.TransportPeers) {
				t.Fatal(s, log, err)
			}
			n := len(log)
			if err = s.Update(update, ops); err != nil || n != len(log) {
				t.Fatal("repeated update", log, err)
			}
			update.TransportPeers[0] = netip.AddrPort{}
			if err = s.Update(update, ops); err == nil || len(log) != n || s.TransportPeers[0] != next {
				t.Fatal("invalid or aliased update", log, err)
			}
		}
	}
}

func TestPolicyListeners(t *testing.T) {
	a, b := tunx.Listener{Addr: netip.MustParseAddrPort("192.0.2.1:7000")}, tunx.Listener{Addr: netip.MustParseAddrPort("[::]:7000"), UDP: true}
	var s State
	var closed []tunx.Listener
	var fault error
	calls := 0
	ops := Ops{Listen: func(c []tunx.Listener) error { calls++; closed = c; return fault }}
	for _, step := range []struct {
		next, closed []tunx.Listener
		calls        int
	}{{[]tunx.Listener{a, b}, nil, 1}, {[]tunx.Listener{a, b}, nil, 1}, {[]tunx.Listener{b}, []tunx.Listener{a}, 2}, {nil, []tunx.Listener{b}, 3}} {
		if err := s.Update(tunx.RoutePolicy{Listeners: step.next}, ops); err != nil || calls != step.calls || !slices.Equal(closed, step.closed) || !slices.Equal(s.Listeners, step.next) {
			t.Fatal(step, s.Listeners, closed, calls, err)
		}
	}
	fault = errors.New("refused")
	if err := s.Update(tunx.RoutePolicy{Listeners: []tunx.Listener{a}}, ops); !errors.Is(err, fault) || s.Listeners != nil {
		t.Fatal("kept a refused change", s.Listeners, err)
	}
}

// A network the host has left is taken out at once.
func TestPolicyLocalNetworks(t *testing.T) {
	a, b := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	var s State
	var inForce []netip.Prefix
	var fault error
	ops := Ops{Listen: func([]tunx.Listener) error {
		if fault == nil {
			inForce = s.LocalNetworks
		}
		return fault
	}}
	for _, next := range [][]netip.Prefix{{a}, {b}, nil, {a}} {
		if err := s.Update(tunx.RoutePolicy{LocalNetworks: next}, ops); err != nil || !slices.Equal(inForce, next) {
			t.Fatal(next, inForce, err)
		}
	}
	fault = errors.New("refused")
	if err := s.Update(tunx.RoutePolicy{LocalNetworks: []netip.Prefix{b}}, ops); !errors.Is(err, fault) || !slices.Equal(s.LocalNetworks, []netip.Prefix{a}) {
		t.Fatal(s.LocalNetworks, err)
	}
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.0.2.1/24")} {
		if err := (tunx.RoutePolicy{LocalNetworks: []netip.Prefix{bad}}).Validate(); err == nil {
			t.Error("accepted", bad)
		}
	}
}
