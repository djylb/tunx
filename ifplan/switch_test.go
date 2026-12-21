package ifplan

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/djylb/tunx"
)

type switchOps struct {
	fakeOps
	servers             []netip.Addr
	failDNS             bool
	readCount, failRead int
}

func (o *switchOps) Inspect() (Observed, error) {
	o.readCount++
	if o.failRead == o.readCount {
		return Observed{}, errors.New("read failure")
	}
	return o.fakeOps.Inspect()
}

func (o *switchOps) DNS() ([]netip.Addr, error) { return slices.Clone(o.servers), nil }

func (o *switchOps) SetDNS(servers []netip.Addr) error {
	o.log = append(o.log, "DNS")
	o.servers = slices.Clone(servers)
	if o.failDNS {
		o.failDNS = false
		return errors.New("partial DNS write")
	}
	return nil
}

func switchPlan(name, addr, route, dns string) tunx.Plan {
	return tunx.Plan{Source: name, Addresses: pp(addr), Routes: tunx.DirectRoutes(pp(route)), DNS: []netip.Addr{netip.MustParseAddr(dns)}}
}

func TestSwitchRollback(t *testing.T) {
	old := switchPlan("a", "192.0.2.1/32", "198.51.100.0/24", "192.0.2.7")
	next := switchPlan("a", "2001:db8::1/128", "2001:db8:1::/64", "2001:db8::7")
	for _, step := range []string{"+a 2001:db8::1/128", "+r 2001:db8:1::/64", "DNS", "-r 198.51.100.0/24", "-a 192.0.2.1/32", "staging", "readback"} {
		t.Run(step, func(t *testing.T) {
			var s State
			o := new(switchOps)
			if _, err := s.Switch(o, o, 1, old); err != nil {
				t.Fatal(err)
			}
			o.log = nil
			o.fail = map[string]bool{step: true}
			o.failDNS = step == "DNS"
			switch step {
			case "readback":
				o.failRead = o.readCount + 3
			case "staging":
				o.failRead = o.readCount + 2
			}
			got, err := s.Switch(o, o, 2, next)
			failure, ok := errors.AsType[*tunx.SwitchError](err)
			if !ok || failure.Rollback != nil || got != (tunx.Applied{}) || s.version != 1 {
				t.Fatalf("result %+v error %v", got, err)
			}
			if step == "readback" {
				want := []string{"+a 2001:db8::1/128", "+r 2001:db8:1::/64", "DNS", "-r 198.51.100.0/24", "-a 192.0.2.1/32",
					"+a 192.0.2.1/32", "+r 198.51.100.0/24", "DNS", "-r 2001:db8:1::/64", "-a 2001:db8::1/128"}
				if !slices.Equal(o.log, want) {
					t.Fatalf("order %v", o.log)
				}
			}
			if len(o.state.Addresses) != 1 || !o.state.Addresses[old.Addresses[0]] || len(o.state.Routes) != 1 || !o.state.Routes[old.Routes[0]] || !slices.Equal(o.servers, old.DNS) {
				t.Fatalf("not restored: %+v DNS %v", o.state, o.servers)
			}
			clear(o.fail)
			if got, err = s.Switch(o, o, 2, next); err != nil || got != (tunx.Applied{V4: 2, V6: 2}) {
				t.Fatalf("retry %+v %v", got, err)
			}
		})
	}
}

func TestSwitchSources(t *testing.T) {
	o := new(switchOps)
	var s State
	a := switchPlan("one", "192.0.2.1/32", "198.51.100.55/24", "192.0.2.53")
	b := switchPlan("two", "192.0.2.1/32", "198.51.100.1/24", "192.0.2.53")
	if _, err := s.Switch(o, o, 1, a, b); err != nil {
		t.Fatal(err)
	}
	a.DNS[0] = netip.Addr{}
	a.Addresses[0] = netip.Prefix{}
	a.Routes[0] = tunx.Route{}
	o.log = nil
	for _, bad := range []tunx.Plan{
		{Source: "two", DNS: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
		{Source: "two", Exclude: pp("198.51.100.0/25")},
		{Source: "two", Addresses: pp("192.0.2.1/24")},
		{Source: "two", Routes: []tunx.Route{{Dst: b.Routes[0].Dst, Src: b.Addresses[0].Addr()}}},
	} {
		_, err := s.Switch(o, o, 2, bad)
		c, ok := errors.AsType[*tunx.ConflictError](err)
		if !ok || c.Source != "two" || c.Other != "one" || c.Item == "" {
			t.Fatalf("conflict %v", err)
		}
	}
	if _, err := s.Set(o, 2, nil, nil); err == nil {
		t.Fatal("Configure displaced active plans")
	}
	if _, err := s.Switch(o, o, 2, tunx.Plan{Source: "two"}); err != nil || len(o.log) != 0 {
		t.Fatalf("shared items changed: %v %v", o.log, err)
	}
	if _, err := s.Switch(o, o, 1, b); !errors.Is(err, tunx.ErrStaleVersion) {
		t.Fatal(err)
	}
	// Transfer a DNS claim and the route in one commit.
	b.DNS[0] = netip.MustParseAddr("192.0.2.54")
	if _, err := s.Switch(o, o, 3, tunx.Plan{Source: "one"}, b); err != nil || !slices.Equal(o.log, []string{"DNS"}) {
		t.Fatalf("transfer %v %v", o.log, err)
	}
	if err := s.Close(o); err != nil || len(o.servers) != 0 {
		t.Fatalf("close %v %v", err, o.servers)
	}
	if _, err := s.Switch(o, o, 4, b); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestSwitchRollbackFailure(t *testing.T) {
	o := new(switchOps)
	var s State
	p := switchPlan("a", "192.0.2.1/32", "198.51.100.0/24", "192.0.2.53")
	o.fail = map[string]bool{"+r 198.51.100.0/24": true, "-a 192.0.2.1/32": true}
	_, err := s.Switch(o, o, 1, p)
	failure, ok := errors.AsType[*tunx.SwitchError](err)
	if !ok || failure.Rollback == nil || !strings.Contains(failure.Operation, "198.51.100.0/24") || !strings.Contains(failure.Rollback.Error(), "192.0.2.1/32") {
		t.Fatalf("wrong failure: %v", err)
	}
	clear(o.fail)
	if _, err := s.Switch(o, o, 1, tunx.Plan{Source: "a"}); err != nil || len(o.state.Addresses) != 0 {
		t.Fatalf("residual ownership %v %v", err, o.state)
	}
}

func TestSwitchBorrowedAndPreferredSource(t *testing.T) {
	var s State
	o := new(switchOps)
	a := pp("192.0.2.1/32", "192.0.2.2/32")
	o.state = Observed{Addresses: map[netip.Prefix]bool{a[0]: true}, Routes: map[tunx.Route]bool{}}
	p := tunx.Plan{Source: "a", Addresses: a, Routes: []tunx.Route{{Dst: pp("198.51.100.0/24")[0], Src: a[0].Addr()}}}
	if _, err := s.Switch(o, nil, 1, p); err != nil {
		t.Fatal(err)
	}
	old := p.Routes[0]
	p.Routes[0].Src = a[1].Addr()
	p.DNS = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	o.failDNS = true
	_, err := s.Switch(o, o, 2, p)
	failure, ok := errors.AsType[*tunx.SwitchError](err)
	if !ok || failure.Rollback != nil || !o.state.Routes[old] || o.state.Routes[p.Routes[0]] {
		t.Fatalf("restore %v %v", err, o.state)
	}
	if _, err := s.Switch(o, nil, 2, tunx.Plan{Source: "a"}); err != nil || len(o.state.Addresses) != 1 || !o.state.Addresses[a[0]] {
		t.Fatalf("borrowed %v %v", err, o.state)
	}
}

func TestMergeExclusions(t *testing.T) {
	p := tunx.Plan{Source: "a", Routes: tunx.DirectRoutes(pp("0.0.0.0/0", "2001:db8::/126")), Exclude: pp("192.0.2.7/24", "2001:db8::1/127")}
	p.Routes[0].Src = netip.MustParseAddr("198.51.100.1")
	got, err := Merge(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Routes) != 25 || got.Routes[24].Dst != pp("2001:db8::2/127")[0] {
		t.Fatal(got.Routes)
	}
	for _, r := range got.Routes {
		if r.Dst.Overlaps(p.Exclude[0]) || r.Dst.Overlaps(p.Exclude[1]) || (r.Dst.Addr().Is4() && r.Src != p.Routes[0].Src) {
			t.Fatal(r)
		}
	}
	for _, bad := range []tunx.Plan{
		{}, {Source: "a", Addresses: []netip.Prefix{{}}}, {Source: "a", Routes: []tunx.Route{{}}},
		{Source: "a", Exclude: []netip.Prefix{{}}}, {Source: "a", DNS: []netip.Addr{netip.IPv6Unspecified()}},
		{Source: "a", Addresses: pp("192.0.2.7/24"), Exclude: pp("192.0.2.0/25")},
	} {
		if _, err := Merge(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if _, err := Merge(p, p); err == nil {
		t.Fatal("duplicate source")
	}
}

func TestConcurrentSwitch(t *testing.T) {
	var s State
	o := new(switchOps)
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two"} {
		wg.Go(func() {
			for v := uint64(1); v <= 10; v++ {
				_, err := s.Switch(o, nil, v, tunx.Plan{Source: name, Addresses: pp("192.0.2.1/32")})
				if err != nil && !errors.Is(err, tunx.ErrStaleVersion) {
					t.Error(err)
				}
				s.Owned()
			}
		})
	}
	wg.Wait()
	if s.version != 10 || len(o.log) != 1 {
		t.Fatalf("version %d log %v", s.version, o.log)
	}
}

func TestSwitchWithdrawPreferredAddress(t *testing.T) {
	var s State
	o := new(switchOps)
	a := tunx.Plan{Source: "address", Addresses: pp("192.0.2.2/32")}
	r := tunx.Plan{Source: "route", Routes: []tunx.Route{{Dst: pp("198.51.100.0/24")[0], Src: a.Addresses[0].Addr()}}}
	if _, err := s.Switch(o, nil, 1, a, r); err != nil {
		t.Fatal(err)
	}
	o.log = nil
	drop := tunx.Plan{Source: a.Source}
	_, err := s.Switch(o, nil, 2, drop)
	c, ok := errors.AsType[*tunx.ConflictError](err)
	if !ok || c.Source != r.Source || c.Other != a.Source || len(o.log) > 0 {
		t.Fatalf("withdrawal: %v %v", err, o.log)
	}
	r.Addresses = a.Addresses
	if _, err := s.Switch(o, nil, 2, drop, r); err != nil || len(o.log) > 0 {
		t.Fatalf("transfer: %v %v", err, o.log)
	}
}

func TestSwitchForeignDNS(t *testing.T) {
	var s State
	o := &switchOps{servers: []netip.Addr{netip.MustParseAddr("192.0.2.55")}}
	p := switchPlan("a", "192.0.2.1/32", "198.51.100.0/24", "192.0.2.53")
	if _, err := s.Switch(o, o, 1, p); err == nil || len(o.log) > 0 {
		t.Fatalf("overwrote external DNS: %v %v", err, o.log)
	}
	p.DNS = nil
	if _, err := s.Switch(o, nil, 1, p); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(o); err != nil || len(o.servers) != 1 {
		t.Fatalf("released foreign DNS: %v %v", err, o.servers)
	}
}
