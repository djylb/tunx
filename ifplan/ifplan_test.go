package ifplan

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/djylb/tunx"
)

type fakeOps struct {
	log   []string
	fail  map[string]bool
	state Observed
}

func (f *fakeOps) do(op string, p netip.Prefix) error {
	f.log = append(f.log, op+" "+p.String())
	if f.fail[op+" "+p.String()] {
		return errors.New("exists")
	}
	switch op {
	case "+a":
		f.state.Addresses[p] = true
	case "-a":
		delete(f.state.Addresses, p)
	}
	return nil
}
func (f *fakeOps) Inspect() (Observed, error) {
	if f.state.Addresses == nil {
		f.state = Observed{Addresses: map[netip.Prefix]bool{}, Routes: map[tunx.Route]bool{}}
	}
	return f.state, nil
}
func (f *fakeOps) AddAddr(p netip.Prefix) error { return f.do("+a", p) }
func (f *fakeOps) DelAddr(p netip.Prefix) error { return f.do("-a", p) }
func (f *fakeOps) AddRoute(r tunx.Route) error {
	if err := f.do("+r", r.Dst); err != nil {
		return err
	}
	f.state.Routes[r] = true
	return nil
}
func (f *fakeOps) DelRoute(r tunx.Route) error {
	if err := f.do("-r", r.Dst); err != nil {
		return err
	}
	delete(f.state.Routes, r)
	return nil
}

func pp(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func TestSetDiff(t *testing.T) {
	var s State
	o := &fakeOps{}
	if _, err := s.Set(o, 1, pp("10.8.0.2/24"), tunx.DirectRoutes(pp("192.168.1.0/24", "fd00::/64"))); err != nil {
		t.Fatal(err)
	}
	want := []string{"+a 10.8.0.2/24", "+r 192.168.1.0/24", "+r fd00::/64"}
	if !slices.Equal(o.log, want) {
		t.Fatalf("first set: %v", o.log)
	}
	o.log = nil
	// Same again: nothing to do.
	if _, err := s.Set(o, 1, pp("10.8.0.2/24"), tunx.DirectRoutes(pp("192.168.1.0/24", "fd00::/64"))); err != nil || len(o.log) != 0 {
		t.Fatalf("idempotent: %v %v", err, o.log)
	}
	// Change: one route and the address go, one route comes.
	if _, err := s.Set(o, 2, pp("10.8.0.3/24"), tunx.DirectRoutes(pp("fd00::/64", "10.9.0.0/16"))); err != nil {
		t.Fatal(err)
	}
	want = []string{"+a 10.8.0.3/24", "+r 10.9.0.0/16", "-r 192.168.1.0/24", "-a 10.8.0.2/24"}
	if !slices.Equal(o.log, want) {
		t.Fatalf("change: %v", o.log)
	}
	o.log = nil
	if _, err := s.Set(o, 3, nil, nil); err != nil {
		t.Fatal(err)
	}
	want = []string{"-r fd00::/64", "-r 10.9.0.0/16", "-a 10.8.0.3/24"}
	if !slices.Equal(o.log, want) {
		t.Fatalf("clear: %v", o.log)
	}
}

// A route that already exists elsewhere is reported, not recorded, so it
// is never removed later (it is not ours), and the others still apply.
func TestSetFailedRouteNotOwned(t *testing.T) {
	var s State
	o := &fakeOps{fail: map[string]bool{"+r 192.168.1.0/24": true}}
	_, err := s.Set(o, 1, nil, tunx.DirectRoutes(pp("192.168.1.0/24", "10.9.0.0/16")))
	if err == nil {
		t.Fatal("want the route error")
	}
	o.log = nil
	if _, err := s.Set(o, 3, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(o.log, []string{"-r 10.9.0.0/16"}) {
		t.Fatalf("clear removed a route it did not set: %v", o.log)
	}
}

func TestOnLink(t *testing.T) {
	got := OnLink(pp("10.8.0.2/24", "10.8.0.1/32", "fd00::2/64", "fd00::1/128"), tunx.DirectRoutes(pp("192.168.1.0/24", "10.8.0.0/24")))
	want := pp("192.168.1.0/24", "10.8.0.0/24", "fd00::/64")
	if !slices.Equal(got, tunx.DirectRoutes(want)) {
		t.Fatalf("OnLink = %v, want %v", got, want)
	}
}

// A failed removal retains ownership for the retry. An earlier plan cannot
// undo the successful family or reinstall the revoked address.
func TestPartialRemovalRetryAndStaleVersion(t *testing.T) {
	var s State
	o := new(fakeOps)
	addrs := pp("192.0.2.2/24", "2001:db8::2/64")
	routes := pp("198.51.100.0/24", "2001:db8:1::/64")
	if _, err := s.Set(o, 1, addrs, tunx.DirectRoutes(routes)); err != nil {
		t.Fatal(err)
	}
	o.fail = map[string]bool{"-r 198.51.100.0/24": true, "-a 192.0.2.2/24": true}
	got, err := s.Set(o, 2, addrs[1:], tunx.DirectRoutes(routes[1:]))
	if err == nil {
		t.Fatalf("partial removal reported success: %+v", got)
	}
	if got != (tunx.Applied{V6: 2}) || len(s.routes) != 2 || len(s.addrs) != 2 {
		t.Fatalf("partial %+v %v", got, err)
	}
	o.log = nil
	if _, err := s.Set(o, 1, addrs, tunx.DirectRoutes(routes)); err == nil || len(o.log) != 0 {
		t.Fatalf("stale: %v %v", err, o.log)
	}
	clear(o.fail)
	if got, err = s.Set(o, 2, addrs[1:], tunx.DirectRoutes(routes[1:])); err != nil || got.V4 != 2 || got.V6 != 2 {
		t.Fatalf("retry %+v %v", got, err)
	}
	if !slices.Equal(o.log, []string{"-r 198.51.100.0/24", "-a 192.0.2.2/24"}) {
		t.Fatalf("retry changed other family: %v", o.log)
	}
	o.state.Addresses[addrs[1]] = false
	got, err = s.Set(o, 2, addrs[1:], tunx.DirectRoutes(routes[1:]))
	if err == nil {
		t.Fatalf("tentative address reported success: %+v", got)
	}
	if got != (tunx.Applied{V4: 2}) {
		t.Fatalf("tentative address %+v %v", got, err)
	}
}

func TestBorrowedAddressAndCanonicalRoute(t *testing.T) {
	var state State
	addr := netip.MustParsePrefix("192.0.2.7/24")
	o := &fakeOps{state: Observed{Addresses: map[netip.Prefix]bool{addr: true}, Routes: map[tunx.Route]bool{}}}
	routes := pp("198.51.100.7/24")
	if _, err := state.Set(o, 1, []netip.Prefix{addr}, tunx.DirectRoutes(routes)); err != nil {
		t.Fatal(err)
	}
	a, r := state.Owned()
	if len(a) != 0 || !slices.Equal(r, pp("198.51.100.0/24")) || routes[0].Addr().String() != "198.51.100.7" {
		t.Fatalf("owned %v %v, input %v", a, r, routes)
	}
	for _, bad := range []struct{ a, r []netip.Prefix }{{a: []netip.Prefix{{}}}, {r: []netip.Prefix{{}}}} {
		if _, err := state.Set(o, 3, bad.a, tunx.DirectRoutes(bad.r)); err == nil {
			t.Fatal("accepted invalid prefix")
		}
	}
	if _, err := state.Set(o, 2, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !o.state.Addresses[addr] || !slices.Equal(o.log, []string{"+r 198.51.100.0/24", "-r 198.51.100.0/24"}) {
		t.Fatalf("borrowed address changed: %v", o.log)
	}
}
