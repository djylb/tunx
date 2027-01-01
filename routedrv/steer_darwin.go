package routedrv

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

var errPFName = errors.New("tunx: invalid PF interface name")

// pfName allows only identifiers suitable for the PF grammar into a rule.
func pfName(name string) bool {
	return name != "" && strings.IndexFunc(name, func(ch rune) bool {
		return (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '_'
	}) < 0
}

func pfFamilyName(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "inet"
	}
	return "inet6"
}

type steerList struct {
	name string // the router's interface
	list []tunx.Steering
}

// hostOnly are ranges that never leave the link they are used on.
var hostOnly = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// Steer implements [tunx.SteerRouter].
func (r *nativeRouter) Steer(list []tunx.Steering) error {
	for _, s := range list {
		if err := s.Validate(); err != nil {
			return err
		}
		if !pfName(s.Interface) || s.Interface == r.name {
			return fmt.Errorf("%w %q", errPFName, s.Interface)
		}
	}
	list = slices.Clone(list)
	for i := range list {
		list[i].Destinations, list[i].Exclude, list[i].Redirects = slices.Clone(list[i].Destinations), slices.Clone(list[i].Exclude), slices.Clone(list[i].Redirects)
	}
	p := r.p
	p.Lock()
	defer p.Unlock()
	if r.closed || p.released {
		return net.ErrClosed
	}
	return p.firewall.setSteer(p, r.link, steerList{r.name, list})
}

func (f *firewall) steers() bool { return len(f.steer) > 0 }

func (f *firewall) fault() error { return f.unread }

func (f *firewall) repair(p *policy) error { return f.apply(p) }

func (f *firewall) unlink(p *policy, link uint64) error { return f.setSteer(p, link, steerList{}) }

func (f *firewall) setSteer(p *policy, link uint64, next steerList) error {
	old := f.steer
	if len(next.list) == 0 && len(old[link].list) == 0 {
		return nil
	}
	f.steer = maps.Clone(old)
	if len(next.list) == 0 {
		delete(f.steer, link)
	} else {
		if f.steer == nil {
			f.steer = make(map[uint64]steerList)
		}
		f.steer[link] = next
	}
	if f.load == nil && f.rules != "" {
		// Connections are ended only for a change.
		if ok, err := f.intact(p); err == nil && ok {
			return nil
		}
	}
	err := f.apply(p)
	if err != nil {
		f.steer = old
		err = errors.Join(err, f.apply(p))
	}
	return err
}

func (f *firewall) steered() []tunx.Steering {
	var all []tunx.Steering
	for _, link := range slices.Sorted(maps.Keys(f.steer)) {
		all = append(all, f.steer[link].list...)
	}
	return all
}

// steerRule is one rule of the steering. Through is empty where the packets
// are dropped; Host instead leaves those to the interface itself alone.
type steerRule struct {
	Interface string       `json:"interface"`
	Source    netip.Prefix `json:"source"`
	Dst       netip.Prefix `json:"dst"`
	Gateway   netip.Addr   `json:"gateway"`
	Through   string       `json:"through,omitempty"`
	Host      bool         `json:"host,omitempty"`
	Inbound   bool         `json:"inbound,omitempty"`
	Retain    bool         `json:"retain,omitempty"`
}

func steerText(rules []steerRule) string {
	var b strings.Builder
	for _, r := range rules {
		af := pfFamilyName(r.Source)
		switch {
		case r.Host:
			_, _ = fmt.Fprintf(&b, "pass in quick on %s %s from %s to (%s) flags any keep state\n", r.Interface, af, r.Source, r.Interface)
		case r.Through == "":
			_, _ = fmt.Fprintf(&b, "block drop in quick on %s %s from %s to %s\n", r.Interface, af, r.Source, r.Dst)
		default:
			_, _ = fmt.Fprintf(&b, "pass in quick on %s route-to (%s %s) %s from %s to %s flags any keep state\n", r.Interface, r.Through, r.Gateway, af, r.Source, r.Dst)
			if r.Inbound {
				_, _ = fmt.Fprintf(&b, "pass out quick on %s reply-to (%s %s) %s from %s to %s flags any keep state\n", r.Interface, r.Through, r.Gateway, af, r.Dst, r.Source)
			}
		}
	}
	return b.String()
}

// retained are the rules that stay without the process and its interface.
func retained(rules []steerRule) []steerRule {
	var out []steerRule
	for _, r := range rules {
		if r.Retain {
			r.Through, r.Gateway, r.Inbound = "", netip.Addr{}, false
			out = append(out, r)
		}
	}
	return out
}

// steerRules come before the guard and end the evaluation: the rules of a
// shared connection behind them would put the packets into the scope of the
// uplink.
//
// The more specific destination comes first, as with routes.
func (f *firewall) steerRules(p *policy) []steerRule {
	type part struct {
		tunx.Steering
		name string
		dst  netip.Prefix
	}
	var parts []part
	for _, link := range slices.Sorted(maps.Keys(f.steer)) {
		for _, s := range f.steer[link].list {
			for _, dst := range s.Destinations {
				parts = append(parts, part{s, f.steer[link].name, dst})
			}
		}
	}
	slices.SortStableFunc(parts, func(a, b part) int { return b.dst.Bits() - a.dst.Bits() })
	known := make(map[string][]netip.Prefix, len(parts))
	f.unread = nil
	var rules []steerRule
	for _, s := range parts {
		rule := steerRule{Interface: s.Interface, Source: s.Source, Retain: s.Retain}
		if s.Gateway.IsValid() {
			rule.Through, rule.Gateway, rule.Inbound = s.name, s.Gateway, s.Inbound
		}
		key := fmt.Sprint(s.Interface, s.Source, s.dst, s.Exclude)
		ranges, err := steerRanges(p, s.Steering, s.dst)
		if err != nil {
			f.unread = err
			var found bool
			if ranges, found = f.known[key]; !found {
				// Which addresses are the host's is unknown, but for those of
				// the interface.
				host := rule
				host.Through, host.Gateway, host.Inbound, host.Host = "", netip.Addr{}, false, true
				rules = append(rules, host)
				rule.Through, rule.Gateway, rule.Inbound = "", netip.Addr{}, false
				ranges = steerWithin(s.Steering, s.dst, nil, nil)
			}
		}
		if err == nil {
			known[key] = ranges
		}
		for _, d := range ranges {
			rule.Dst = d
			rules = append(rules, rule)
		}
	}
	if f.unread == nil {
		f.known = known
	}
	return rules
}

// steerRanges takes out of one destination what the host itself answers, and
// the networks within that it reaches over other interfaces.
func steerRanges(p *policy, s tunx.Steering, dst netip.Prefix) ([]netip.Prefix, error) {
	table, err := p.ops.read(s.Source.Addr().Is4(), p.cfg.Table)
	if err != nil {
		return nil, fmt.Errorf("tunx: steering without the routes of the host: %w", err)
	}
	var reserved, foreign []netip.Prefix
	for row, seen := range table {
		switch {
		case seen.localDelivery:
			reserved = append(reserved, row.Dst)
		case p.links[row.Link] == nil && !seen.marked && !row.Scoped && row.Dst.Bits() >= dst.Bits():
			foreign = append(foreign, row.Dst)
		}
	}
	return steerWithin(s, dst, reserved, foreign), nil
}

func steerWithin(s tunx.Steering, dst netip.Prefix, reserved, foreign []netip.Prefix) []netip.Prefix {
	exclude := slices.Clone(s.Exclude)
	if s.Source.Bits() > 0 {
		exclude = append(exclude, s.Source)
	}
	plan := routePlan{via: []netip.Prefix{dst}, throw: exclude}
	// Only a conflict under tunnelLocal is an error.
	out, _, _ := plan.destinations(dst.Addr().Is4(), foreign, slices.Concat(hostOnly, reserved), false)
	return out
}

// steerWay is what a list does with a connection.
type steerWay struct {
	gateway        netip.Addr
	through        string
	found, inbound bool
}

func steerWayOf(rules []steerRule, name string, a, b netip.Addr) steerWay {
	for _, r := range rules {
		if !r.Host && r.Interface == name && (r.Source.Contains(a) && r.Dst.Contains(b) || r.Source.Contains(b) && r.Dst.Contains(a)) {
			return steerWay{r.Gateway, r.Through, true, r.Inbound}
		}
	}
	return steerWay{}
}

// disconnectSteered ends the connections that the change from before to after
// gives another way: PF keeps the old one for them. With lapsed the rules of
// before were not in force, and every connection under a rule counts.
func disconnectSteered(before, after []steerRule, lapsed bool) error {
	if len(before)+len(after) == 0 || !lapsed && slices.Equal(before, after) {
		return nil
	}
	return killStates(func(state []byte) []pfKill { return steerKills(before, after, lapsed, state) })
}

func steerKills(before, after []steerRule, lapsed bool, state []byte) []pfKill {
	name := unix.ByteSliceToString(state[pfInterface:pfLAN])
	near, far := state[pfLAN:pfLAN+24], state[pfExternalLAN:pfExternalLAN+24]
	size := 16
	if state[pfFamily] == unix.AF_INET {
		size = 4
	}
	a, _ := netip.AddrFromSlice(near[:size])
	b, _ := netip.AddrFromSlice(far[:size])
	was, is := steerWayOf(before, name, a, b), steerWayOf(after, name, a, b)
	if was == is && (!lapsed || !is.found) {
		return nil
	}
	// The kernel compares in the direction of the first packet.
	return []pfKill{killOf(state, near, far), killOf(state, far, near)}
}

func recoverFailOpen(c tunx.RouteConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	store, err := lockPolicy(c.PriorityBase)
	if err != nil {
		return err
	}
	p := &policy{cfg: c, store: store, writeJournal: store.write}
	b, err := store.read()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = nil
	case err == nil:
		if err = json.Unmarshal(b, &p.log); err == nil {
			err = p.failOpen(flushRedirects, loadAnchor, disconnectSteered)
		}
	}
	return errors.Join(err, store.close())
}

func (p *policy) failOpen(flush func(*policy) error, load func(*policy, string) error, disconnect func(before, after []steerRule, lapsed bool) error) error {
	if !p.log.Anchor {
		return nil
	}
	log := &p.log.Firewall
	if err := flush(p); err != nil {
		return err
	}
	if err := load(p, log.Rest); err != nil {
		return err
	}
	kept := retained(log.Steer)
	if err := disconnect(log.Steer, kept, false); err != nil {
		return err
	}
	log.Steer = kept
	return p.save()
}
