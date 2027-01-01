package routedrv

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

var (
	steerSource = netip.MustParsePrefix("192.0.2.0/24")
	steerTarget = netip.MustParsePrefix("198.51.100.0/24")
	steerHop    = netip.MustParseAddr("203.0.113.1")
)

// steerOutput renders the rules of a policy with the given list and host table.
func steerOutput(t *testing.T, guard *guardRules, table routeTable, list ...tunx.Steering) string {
	t.Helper()
	p, _ := fakeNativePolicy(t, table)
	p.links[9] = &nativeRouter{p: p, link: 9, name: "utun9"}
	p.firewall = firewall{guard: guard, steer: map[uint64]steerList{9: {name: "utun9", list: list}}}
	rules, _, err := p.firewall.render(p)
	if err != nil {
		t.Fatal(err)
	}
	parseRules(t, rules)
	return rules
}

// parseRules needs neither root nor the interfaces.
func parseRules(t *testing.T, rules string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/sbin/pfctl", "-n", "-o", "none", "-R", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s\n%s", out, rules)
	}
}

func TestSteerRules(t *testing.T) {
	six := netip.MustParsePrefix("2001:db8:1::/64")
	for name, c := range map[string]struct {
		entry tunx.Steering
		want  string
	}{
		"outbound": {
			tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Gateway: steerHop},
			"pass in quick on bridge9 route-to (utun9 203.0.113.1) inet from 192.0.2.0/24 to 198.51.100.0/24 flags any keep state\n",
		},
		"both": {
			tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Gateway: steerHop, Inbound: true},
			"pass in quick on bridge9 route-to (utun9 203.0.113.1) inet from 192.0.2.0/24 to 198.51.100.0/24 flags any keep state\n" +
				"pass out quick on bridge9 reply-to (utun9 203.0.113.1) inet from 198.51.100.0/24 to 192.0.2.0/24 flags any keep state\n",
		},
		"dropped": {
			tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Inbound: true},
			"block drop in quick on bridge9 inet from 192.0.2.0/24 to 198.51.100.0/24\n",
		},
		"IPv6": {
			tunx.Steering{Interface: "bridge9", Source: six, Destinations: []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/64")}, Gateway: netip.MustParseAddr("2001:db8:3::1")},
			"pass in quick on bridge9 route-to (utun9 2001:db8:3::1) inet6 from 2001:db8:1::/64 to 2001:db8:2::/64 flags any keep state\n",
		},
		"nothing": {tunx.Steering{Interface: "bridge9", Source: steerSource, Gateway: steerHop}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := steerOutput(t, nil, nil, c.entry); got != c.want {
				t.Fatalf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

// Everything goes into the tunnel, or nowhere, except what the host itself
// answers: otherwise the senders lose DHCP, DNS and the services of the host.
func TestSteerEverything(t *testing.T) {
	table := routeTable{
		{Link: 3, Dst: netip.MustParsePrefix("192.0.2.1/32")}:    {localDelivery: true},
		{Link: 3, Dst: netip.MustParsePrefix("192.0.2.255/32")}:  {localDelivery: true},
		{Link: 4, Dst: netip.MustParsePrefix("203.0.113.77/32")}: {localDelivery: true},
		{Link: 4, Dst: netip.MustParsePrefix("203.0.113.0/24")}:  {},
	}
	exclude := netip.MustParsePrefix("10.9.0.0/16")
	for _, hop := range []netip.Addr{steerHop, {}} {
		rules := steerOutput(t, nil, table, tunx.Steering{
			Interface: "bridge9", Source: steerSource, Gateway: hop, Exclude: []netip.Prefix{exclude},
			Destinations: []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)},
		})
		for addr, want := range map[string]bool{
			"1.1.1.1": true, "203.0.112.78": true, "203.0.113.78": false, "10.8.0.1": true, "223.255.255.255": true,
			"192.0.2.1": false, "192.0.2.77": false, "192.0.2.255": false, "203.0.113.77": false,
			"255.255.255.255": false, "224.0.0.251": false, "169.254.1.1": false, "10.9.1.1": false, "127.0.0.1": false,
		} {
			if got := steers(t, rules, netip.MustParseAddr(addr)); got != want {
				t.Errorf("gateway %v: %s steered %v", hop, addr, got)
			}
		}
	}
	rules := steerOutput(t, nil, nil, tunx.Steering{Interface: "bridge9", Source: netip.PrefixFrom(netip.IPv6Unspecified(), 0), Destinations: []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}})
	for addr, want := range map[string]bool{"2001:db8::1": true, "fd00::1": true, "fe80::1": false, "ff02::1": false, "::1": false} {
		if got := steers(t, rules, netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s steered %v", addr, got)
		}
	}
}

// The default route of the host is no other network.
func TestSteerDefaultRoute(t *testing.T) {
	for _, p := range []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)} {
		if got, want := steerWithin(tunx.Steering{}, p, nil, []netip.Prefix{p}), steerWithin(tunx.Steering{}, p, nil, nil); len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

// Networks that the host reaches over other interfaces stay there, unless the
// destination is the narrower one. A route of the router is none of these.
func TestSteerForeignRoutes(t *testing.T) {
	everything := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	tunnel, lan := netip.MustParsePrefix("100.100.0.0/16"), netip.MustParsePrefix("203.0.113.0/24")
	table := routeTable{
		{Link: 4, Dst: everything}:                {},
		{Link: 4, Dst: lan}:                       {},
		{Link: 7, Dst: tunnel}:                    {},
		{Link: 7, Dst: steerTarget, Scoped: true}: {},
		{Link: 9, Dst: steerTarget}:               {},
	}
	for _, hop := range []netip.Addr{steerHop, {}} {
		rules := steerOutput(t, nil, table, tunx.Steering{Interface: "bridge9", Source: steerSource, Gateway: hop, Destinations: []netip.Prefix{everything}})
		for addr, want := range map[string]bool{"1.1.1.1": true, "198.51.100.7": true, "100.100.1.1": false, "203.0.113.9": false} {
			if got := steers(t, rules, netip.MustParseAddr(addr)); got != want {
				t.Errorf("gateway %v: %s steered %v", hop, addr, got)
			}
		}
	}
	// The own, more specific destination wins over a wider foreign route.
	own := netip.MustParsePrefix("100.100.7.0/24")
	rules := steerOutput(t, nil, table, tunx.Steering{Interface: "bridge9", Source: steerSource, Gateway: steerHop, Destinations: []netip.Prefix{own}})
	if !steers(t, rules, netip.MustParseAddr("100.100.7.1")) {
		t.Error("lost to a wider route")
	}
}

func steers(t *testing.T, rules string, addr netip.Addr) bool {
	t.Helper()
	found := false
	for line := range strings.Lines(rules) {
		fields := strings.Fields(line)
		to := slices.Index(fields, "to")
		prefix, err := netip.ParsePrefix(fields[to+1])
		if err != nil {
			t.Fatal(line, err)
		}
		found = found || prefix.Contains(addr)
	}
	return found
}

// As with routes the more specific destination wins, also between routers,
// whatever its ranges became through the exclusions.
func TestSteerOrder(t *testing.T) {
	everything := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	p, _ := fakeNativePolicy(t, routeTable{{Link: 4, Dst: netip.PrefixFrom(steerTarget.Addr().Next(), 32)}: {localDelivery: true}})
	entry := func(dst netip.Prefix) []tunx.Steering {
		return []tunx.Steering{{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{dst}, Gateway: steerHop}}
	}
	p.firewall = firewall{steer: map[uint64]steerList{8: {"utun8", entry(everything)}, 9: {"utun9", entry(steerTarget)}}}
	rules, _, err := p.firewall.render(p)
	if err != nil {
		t.Fatal(err)
	}
	last := strings.LastIndex(rules, "utun9")
	if first := strings.Index(rules, "utun8"); last < 0 || first < last {
		t.Fatal(rules)
	}
}

// The kill switch closes every other interface. What the host sends to the
// steered range is no leak, and the list comes first.
func TestSteerWithGuard(t *testing.T) {
	entry := tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Gateway: steerHop}
	for _, block := range []bool{true, false} {
		rules := steerOutput(t, &guardRules{block: block}, nil, entry)
		if !strings.HasPrefix(rules, "pass in quick on bridge9 route-to") {
			t.Fatal(rules)
		}
		p, _ := fakeNativePolicy(t, nil)
		f := firewall{guard: &guardRules{block: block}}
		guard, steer, err := f.render(p)
		if err != nil {
			t.Fatal(err)
		}
		if rest := f.rest(p, guard, steer); rest != "" != block || block && rest != guard {
			t.Fatalf("left by a guard with block %v:\n%s", block, rest)
		}
		if open := strings.Contains(rules, "pass out on bridge9 inet from any to 192.0.2.0/24 no state tag tunx_0\n"); open != block {
			t.Fatal(rules)
		}
	}
}

func TestSteerValidate(t *testing.T) {
	good := tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Gateway: steerHop}
	for name, change := range map[string]func(*tunx.Steering){
		"no interface": func(s *tunx.Steering) { s.Interface = "" },
		"rule text":    func(s *tunx.Steering) { s.Interface = "en0 all\npass quick" },
		"own card":     func(s *tunx.Steering) { s.Interface = "utun9" },
		"host bits":    func(s *tunx.Steering) { s.Source = netip.MustParsePrefix("192.0.2.1/24") },
		"family":       func(s *tunx.Steering) { s.Destinations = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")} },
		"gateway":      func(s *tunx.Steering) { s.Gateway = netip.MustParseAddr("2001:db8::1") },
	} {
		entry := good
		change(&entry)
		p, _ := fakeNativePolicy(t, nil)
		r := &nativeRouter{p: p, link: 9, name: "utun9"}
		p.links[9] = r
		p.firewall.load = func(*firewall, *policy) error { t.Error(name, "changed the system"); return nil }
		if err := r.Steer([]tunx.Steering{entry}); err == nil {
			t.Error(name, "accepted")
		}
	}
}

// A refused list leaves the previous one in force; Close withdraws it, and
// the guard of the policy stays.
func TestSteerReplace(t *testing.T) {
	p, _ := fakeNativePolicy(t, nil)
	r := &nativeRouter{p: p, link: 9, name: "utun9", done: make(chan struct{})}
	p.links[9] = r
	var loaded string
	var fault error
	p.firewall.load = func(f *firewall, p *policy) error {
		rules, _, err := f.render(p)
		if fault != nil && rules != loaded {
			return fault
		}
		loaded = rules
		return err
	}
	p.firewall.guard = &guardRules{}
	list := []tunx.Steering{{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{steerTarget}, Gateway: steerHop}}
	if err := r.Steer(list); err != nil || !strings.Contains(loaded, steerTarget.String()) {
		t.Fatal(loaded, err)
	}
	before := loaded
	list[0].Destinations[0] = steerSource // the list was copied
	fault = errors.New("injected")
	if err := r.Steer(nil); !errors.Is(err, fault) || loaded != before {
		t.Fatal(loaded, err)
	}
	if err := r.Close(); !errors.Is(err, fault) || loaded != before {
		t.Fatal(loaded, err)
	}
	fault = nil
	if err := r.Close(); err != nil || strings.Contains(loaded, "bridge9") || !strings.Contains(loaded, "port = 53") {
		t.Fatal(loaded, err)
	}
}

// Only connections that a change gives another way end: the others would
// break for a route that another program adds.
func TestSteerStates(t *testing.T) {
	everything := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	tunnel := func(dst netip.Prefix, name string) steerRule {
		return steerRule{Interface: "bridge9", Source: steerSource, Dst: dst, Gateway: steerHop, Through: name}
	}
	dropped := steerRule{Interface: "bridge9", Source: steerSource, Dst: steerTarget}
	host := steerRule{Interface: "bridge9", Source: steerSource, Host: true}
	half := func(s string) steerRule { return tunnel(netip.MustParsePrefix(s), "utun9") }
	state := func(iface, a, b string) []byte {
		s := make([]byte, pfStateSize)
		copy(s[pfInterface:], iface)
		for i, v := range map[int]string{pfLAN: a, pfExternalLAN: b} {
			copy(s[i:], netip.MustParseAddr(v).AsSlice())
		}
		s[pfFamily], s[pfProtocol] = unix.AF_INET, unix.IPPROTO_TCP
		return s
	}
	out, in := state("bridge9", "192.0.2.7", "198.51.100.3"), state("bridge9", "198.51.100.3", "192.0.2.7")
	for name, c := range map[string]struct {
		before, after []steerRule
		state         []byte
		lapsed, want  bool
	}{
		"added":             {nil, []steerRule{tunnel(steerTarget, "utun9")}, out, false, true},
		"added, inbound":    {nil, []steerRule{tunnel(steerTarget, "utun9")}, in, false, true},
		"another target":    {nil, []steerRule{tunnel(steerTarget, "utun9")}, state("bridge9", "192.0.2.7", "203.0.113.3"), false, false},
		"another interface": {nil, []steerRule{tunnel(steerTarget, "utun9")}, state("en9", "192.0.2.7", "198.51.100.3"), false, false},
		"to the host":       {nil, []steerRule{host}, out, false, false},
		"withdrawn":         {[]steerRule{tunnel(steerTarget, "utun9")}, nil, out, false, true},
		"other tunnel":      {[]steerRule{tunnel(steerTarget, "utun9")}, []steerRule{tunnel(steerTarget, "utun8")}, out, false, true},
		"dropped":           {[]steerRule{tunnel(steerTarget, "utun9")}, []steerRule{dropped}, out, false, true},
		"same way, cut up":  {[]steerRule{tunnel(everything, "utun9")}, []steerRule{half("0.0.0.0/1"), half("192.0.0.0/2")}, out, false, false},
		"left to the host":  {[]steerRule{tunnel(everything, "utun9")}, []steerRule{half("0.0.0.0/1")}, out, false, true},
		"first rule":        {[]steerRule{tunnel(steerTarget, "utun9"), tunnel(everything, "utun8")}, []steerRule{tunnel(steerTarget, "utun9")}, out, false, false},
		"rules were gone":   {[]steerRule{tunnel(steerTarget, "utun9")}, []steerRule{tunnel(steerTarget, "utun9")}, out, true, true},
	} {
		if kills := steerKills(c.before, c.after, c.lapsed, c.state); len(kills) > 0 != c.want {
			t.Errorf("%s: %+v, want %v", name, kills, c.want)
		}
	}
}

// Without the routes of the host the guard goes on, and steered packets keep
// their way or are dropped. They never take the way of the host.
func TestSteerUnreadable(t *testing.T) {
	p, _ := fakeNativePolicy(t, nil)
	read, fault := p.ops.read, error(nil)
	p.ops.read = func(v4 bool, table uint32) (routeTable, error) {
		if fault != nil {
			return nil, fault
		}
		return read(v4, table)
	}
	entry := func(dst netip.Prefix) tunx.Steering {
		return tunx.Steering{Interface: "bridge9", Source: steerSource, Destinations: []netip.Prefix{dst}, Gateway: steerHop}
	}
	f := &p.firewall
	*f = firewall{guard: &guardRules{block: true}, steer: map[uint64]steerList{9: {"utun9", []tunx.Steering{entry(steerTarget)}}}}
	good, _, err := f.render(p)
	if err != nil || f.fault() != nil {
		t.Fatal(err, f.fault())
	}
	fault = errors.New("injected")
	again, _, err := f.render(p)
	if err != nil || again != good || !errors.Is(f.fault(), fault) {
		t.Fatalf("%v, %v\n%s", err, f.fault(), again)
	}
	other := netip.MustParsePrefix("10.7.0.0/16")
	f.steer[9] = steerList{"utun9", []tunx.Steering{entry(steerTarget), entry(other)}}
	rules, _, err := f.render(p)
	if err != nil {
		t.Fatal(err)
	}
	parseRules(t, rules)
	for _, want := range []string{
		"route-to (utun9 203.0.113.1) inet from 192.0.2.0/24 to 198.51.100.0/24 ",
		"pass in quick on bridge9 inet from 192.0.2.0/24 to (bridge9) flags any keep state\nblock drop in quick on bridge9 inet from 192.0.2.0/24 to 10.7.0.0/16\n",
		"block drop out quick all ! tagged",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	fault = nil
	if rules, _, _ = f.render(p); f.fault() != nil || strings.Contains(rules, "drop in") {
		t.Fatal(f.fault(), rules)
	}
}

// After a crash a policy that need not block gives the network back, except
// what is to stay within its tunnel.
func TestFailOpen(t *testing.T) {
	everything := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	rules := []steerRule{
		{Interface: "bridge9", Source: steerSource, Dst: steerTarget, Gateway: steerHop, Through: "utun9", Inbound: true, Retain: true},
		{Interface: "bridge9", Source: steerSource, Dst: everything, Gateway: steerHop, Through: "utun9"},
	}
	rest := steerText(retained(rules))
	if rest != "block drop in quick on bridge9 inet from 192.0.2.0/24 to 198.51.100.0/24\n" {
		t.Fatal(rest)
	}
	var saved journal
	p := &policy{writeJournal: func(b []byte) error { return json.Unmarshal(b, &saved) }}
	p.log = journal{Anchor: true, Firewall: firewallJournal{Steer: rules, Rest: rest, Token: 7}}
	var loaded string
	var after []steerRule
	var flushed int
	run := func() error {
		return p.failOpenWith(func(*policy) error { flushed++; return nil }, func(_ *policy, s string) error { loaded = s; return nil }, func(_, kept []steerRule, _ bool) error { after = kept; return nil })
	}
	if err := run(); err != nil || loaded != rest || flushed != 1 || len(after) != 1 || after[0].Through != "" {
		t.Fatal(loaded, after, err)
	}
	if !saved.Anchor || saved.Firewall.Token != 7 || !slices.Equal(saved.Firewall.Steer, after) {
		t.Fatalf("the next claim cannot clean up: %+v", saved)
	}
	p.log.Anchor, loaded = false, "untouched"
	if err := run(); err != nil || loaded != "untouched" {
		t.Fatal(loaded, err)
	}
}

// Another interface for the same connection leaves nothing at the old one, and
// two halves of another tunnel take the place of the default route.
func TestSteerMoves(t *testing.T) {
	everything := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	p, _ := fakeNativePolicy(t, routeTable{{Link: 4, Dst: everything[0]}: {}})
	r := &nativeRouter{p: p, link: 9, name: "utun9", done: make(chan struct{})}
	p.links[9] = r
	var loaded string
	p.firewall.load = func(f *firewall, p *policy) (err error) { loaded, _, err = f.render(p); return err }
	for _, name := range []string{"bridge9", "bridge10"} {
		if err := r.Steer([]tunx.Steering{{Interface: name, Source: steerSource, Destinations: everything, Gateway: steerHop}}); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(loaded, "bridge10") || strings.Contains(loaded, "bridge9 ") {
		t.Fatal(loaded)
	}
	p.ops.read = func(bool, uint32) (routeTable, error) {
		return routeTable{{Link: 7, Dst: netip.MustParsePrefix("0.0.0.0/1")}: {}, {Link: 7, Dst: netip.MustParsePrefix("128.0.0.0/1")}: {}}, nil
	}
	rules, _, err := p.firewall.render(p)
	if err != nil || rules != "" {
		t.Fatal(rules, err)
	}
	// So do the routes of the router itself.
	if got, _, err := (routePlan{via: everything}).destinations(true, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}, nil, false); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}
