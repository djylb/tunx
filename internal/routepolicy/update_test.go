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
