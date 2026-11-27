package routedrv

import (
	"net/netip"
	"slices"
	"testing"
)

func TestNativeLongestPrefix(t *testing.T) {
	prefixes := func(ss ...string) []netip.Prefix {
		var ps []netip.Prefix
		for _, s := range ss {
			ps = append(ps, netip.MustParsePrefix(s))
		}
		return ps
	}
	via := prefixes("0.0.0.0/0", "192.0.2.32/28", "192.0.2.64/26", "2001:db8::/124")
	throw := prefixes("192.0.2.0/24", "192.0.2.64/26", "2001:db8::4/126")
	local := prefixes("192.0.2.33/32", "2001:db8::b/128")
	p, err := newPlan(via, throw, netip.Addr{}, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v4 := range []bool{true, false} {
		got, overlap, e := p.destinations(v4, local, nil, false)
		if e != nil || len(overlap) != 1 {
			t.Fatalf("overlap %v: %v", overlap, e)
		}
		for _, d := range got {
			if d.Bits() == 0 {
				t.Fatal("replaced default route")
			}
		}
		for _, tc := range []struct {
			ip  string
			via bool
		}{
			{"192.0.2.1", false}, {"192.0.2.32", true}, {"192.0.2.33", false},
			{"192.0.2.80", false}, {"198.51.100.7", true}, {"2001:db8::4", false},
			{"2001:db8::8", true}, {"2001:db8::b", false}, {"2001:db8::10", false},
		} {
			ip := netip.MustParseAddr(tc.ip)
			if ip.Is4() != v4 {
				continue
			}
			if found := slices.ContainsFunc(got, func(d netip.Prefix) bool { return d.Contains(ip) }); found != tc.via {
				t.Errorf("%s routed %t", ip, found)
			}
		}
	}
	if _, _, err = p.destinations(true, local, nil, true); err == nil {
		t.Fatal("foreign host route reported as overridden")
	}
}

func TestNativeSplitDefault(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "::/0"} {
		p := netip.MustParsePrefix(s)
		plan := routePlan{via: []netip.Prefix{p}}
		got, _, err := plan.destinations(p.Addr().Is4(), nil, nil, false)
		if err != nil || len(got) != 2 || got[0].Bits() != 1 || got[1].Bits() != 1 || got[0].Overlaps(got[1]) {
			t.Fatalf("%s: %v %v", p, got, err)
		}
	}
}
