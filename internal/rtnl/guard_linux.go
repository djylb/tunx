//go:build linux

package rtnl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// Offsets from RouteConfig.PriorityBase. DNS precedes the router rules,
// and the kill switch follows them.
const (
	prioDNSOwn      = 0                           // +0 udp, +1 tcp: marked dport 53 → the main table
	prioDNS         = 2                           // +0 udp, +1 tcp: dport 53 → the intercept table
	prioDNSBlock    = 4                           // +0 udp, +1 tcp: dport 53 → the block table
	prioTransition  = 10                          // block before both main-table shortcuts during an update
	prioBlockLocal  = 14                          // the main table without its default routes
	prioBlock       = tunx.RoutePriorityCount - 1 // everything unmarked → the block table
	dnsPort         = 53
	sizeofRuleHdr   = 12
	sizeofPortRange = 4
)

// Guard is the exit guard beside the intercept policy of the
// device in use: while an exit is used, DNS of unmarked sockets (port 53,
// UDP and TCP) looks up the intercept table before the main table's
// specific routes, so a resolver on the local network is asked through
// the exit too. With block (the kill switch) a table of its own holds
// unreachable default routes for both families; unmarked packets that the
// intercept table no longer routes (the exit's device is gone) end there
// instead of on the host's default routes, and DNS that would leave by
// the main table is refused the same way. The local network (the main
// table's specific routes) stays reachable unless TunnelLocal is set. Rules and routes of it
// removed from outside are installed again on the same
// rtnetlink watch as the Router's. Close removes all of it.
type Guard struct {
	shared *Rules
	w      *watch
	stop   context.CancelFunc
	ended  chan struct{} // the watch's end
	fd     int
	rules  []ruleKey
	cfg    tunx.RouteConfig
	block  uint32
	held   bool // the block of an earlier claim
}

// Hold goes on with the block that an earlier claim left, until OpenGuard
// takes it over.
func (rs *Rules) Hold() error {
	c := rs.cfg
	g, err := rs.newGuard()
	if err != nil {
		return err
	}
	g.rules, g.block, g.held = slices.Concat(dnsRules(c), blockRules(c)), c.BlockTable, true
	rs.mu.Lock()
	rs.guard = g
	rs.mu.Unlock()
	g.watch()
	// Part of it can be missing. A failure leaves the rest in force.
	if _, err = g.check(); err != nil {
		rs.Leave()
	}
	return err
}

func (rs *Rules) newGuard() (*Guard, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	w, err := openWatch()
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &Guard{shared: rs, fd: fd, w: w, cfg: rs.cfg}, nil
}

func (g *Guard) watch() {
	ctx, stop := context.WithCancel(context.Background())
	g.stop, g.ended = stop, make(chan struct{})
	go func() {
		defer close(g.ended)
		g.w.run(ctx, guardKept{g, g.cfg.Report})
	}()
}

// Leave ends the watch of a block that no guard took over. Its rules and
// routes stay.
func (rs *Rules) Leave() {
	rs.mu.Lock()
	g := rs.guard
	if g == nil || !g.held {
		rs.mu.Unlock()
		return
	}
	rs.guard = nil
	rs.mu.Unlock()
	g.stop()
	<-g.ended
	_, _ = g.w.close(), unix.Close(g.fd)
	g.fd = 0
}

// OpenGuard installs DNS capture and optionally the kill switch under the
// current claim. It reports subsequent repairs through c.Report.
func (rs *Rules) OpenGuard(block bool) (*Guard, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if g := rs.guard; g != nil {
		if !g.held {
			return nil, fs.ErrExist
		}
		if err := g.setBlockLocked(block); err != nil {
			return nil, err // it still blocks
		}
		g.held = false
		return g, nil
	}
	c := rs.cfg
	g, err := rs.newGuard()
	if err != nil {
		return nil, err
	}
	for _, r := range dnsRules(c) {
		if err := r.request(g.fd, unix.RTM_NEWRULE); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, errors.Join(err, g.closeLocked())
		}
		g.rules = append(g.rules, r)
	}
	if block {
		if err := g.setBlockLocked(true); err != nil {
			return nil, errors.Join(err, g.closeLocked())
		}
	}
	g.watch()
	rs.guard = g
	return g, nil
}

func dnsRules(c tunx.RouteConfig) []ruleKey {
	rules := make([]ruleKey, 0, 8)
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for i, proto := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
			rules = append(rules, ruleKey{fam: fam, prio: c.PriorityBase + prioDNSOwn + uint32(i), table: unix.RT_TABLE_MAIN, proto: proto, mark: c.Mark.Value, mask: c.Mark.Mask},
				ruleKey{fam: fam, prio: c.PriorityBase + prioDNS + uint32(i), table: c.Table, proto: proto})
		}
	}
	return rules
}

func blockRules(c tunx.RouteConfig) []ruleKey {
	out := make([]ruleKey, 0, 8)
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for i, proto := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
			out = append(out, ruleKey{fam: fam, prio: c.PriorityBase + prioDNSBlock + uint32(i), table: c.BlockTable, proto: proto})
		}
		if !c.TunnelLocal {
			out = append(out, ruleKey{fam: fam, prio: c.PriorityBase + prioBlockLocal, table: unix.RT_TABLE_MAIN, suppress: true})
		}
		out = append(out, blockRule(c, fam))
	}
	return out
}

func blockRule(c tunx.RouteConfig, fam uint8) ruleKey {
	return ruleKey{fam: fam, prio: c.PriorityBase + prioBlock, table: c.BlockTable, mark: c.Mark.Value, mask: c.Mark.Mask, invert: true}
}

var defaultRoutes = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}

// SetBlock turns the kill switch on or off while the DNS rules stay: on,
// its routes and rules are added before anything else changes; off, only
// they are removed. A switch never opens a window without the DNS
// capture. A failed add removes what it added and leaves the guard
// as it was.
func (g *Guard) SetBlock(on bool) error {
	g.shared.mu.Lock()
	defer g.shared.mu.Unlock()
	return g.setBlockLocked(on)
}

func (g *Guard) setBlockLocked(on bool) error {
	if g.fd <= 0 {
		return errors.New("tunx: exit guard closed")
	}
	if on == (g.block != 0) {
		return nil
	}
	if !on {
		return g.removeBlockLocked()
	}
	var routes []netip.Prefix
	var rules []ruleKey
	undo := func() {
		for _, r := range rules {
			_ = r.request(g.fd, unix.RTM_DELRULE)
		}
		for _, d := range routes {
			_ = unreachableReq(g.fd, unix.RTM_DELROUTE, g.cfg.BlockTable, d)
		}
	}
	for _, d := range defaultRoutes {
		if err := unreachableReq(g.fd, unix.RTM_NEWROUTE, g.cfg.BlockTable, d); err != nil && !errors.Is(err, unix.EEXIST) {
			undo()
			return fmt.Errorf("tunx: kill switch route %s: %w", d, err)
		}
		routes = append(routes, d)
	}
	cfg := g.cfg
	cfg.TunnelLocal = g.shared.live.Pending || g.shared.live.TunnelLocal
	for _, r := range blockRules(cfg) {
		if err := r.request(g.fd, unix.RTM_NEWRULE); err != nil && !errors.Is(err, unix.EEXIST) {
			undo()
			return err
		}
		rules = append(rules, r)
	}
	g.rules = append(g.rules, rules...)
	g.block = g.cfg.BlockTable
	return nil
}

// removeBlockLocked removes the kill switch's rules, then its routes.
func (g *Guard) removeBlockLocked() error {
	if g.block == 0 {
		return nil
	}
	var errs []error
	for _, r := range g.rules {
		if r.prio >= g.cfg.PriorityBase+prioDNSBlock {
			errs = append(errs, r.request(g.fd, unix.RTM_DELRULE))
		}
	}
	for _, d := range defaultRoutes {
		errs = append(errs, removed(unreachableReq(g.fd, unix.RTM_DELROUTE, g.block, d)))
	}
	err := errors.Join(errs...)
	if err == nil {
		g.rules = slices.DeleteFunc(g.rules, func(r ruleKey) bool { return r.prio >= g.cfg.PriorityBase+prioDNSBlock })
		g.block = 0
	}
	return err
}

func removed(err error) error {
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

// Close removes the rules and the kill switch's routes.
func (g *Guard) Close() error {
	// The watch ends first: its check takes g.shared.mu, and the removals
	// below are the guard's own.
	if g.stop != nil {
		g.stop()
		<-g.ended
	}
	g.shared.mu.Lock()
	defer g.shared.mu.Unlock()
	return g.closeLocked()
}

func (g *Guard) closeLocked() error {
	if g.fd <= 0 {
		return nil
	}
	errs := []error{g.w.close(), g.removeBlockLocked()}
	if g.shared.guard == g {
		g.shared.guard = nil
		errs = append(errs, g.shared.detach(g.fd))
	}
	for _, r := range g.rules {
		errs = append(errs, removed(r.request(g.fd, unix.RTM_DELRULE)))
	}
	g.rules = nil
	errs = append(errs, unix.Close(g.fd))
	g.fd = 0
	return errors.Join(errs...)
}

// check installs again the rules and kill switch routes that are gone
// (an add of a present one is refused by the kernel and kept): the
// count installed again and the failures.
func (g *Guard) check() (int, error) {
	g.shared.mu.Lock()
	defer g.shared.mu.Unlock()
	if g.fd <= 0 {
		return 0, nil
	}
	n := 0
	var errs []error
	note := func(err error) {
		switch {
		case err == nil:
			n++
		case !errors.Is(err, unix.EEXIST):
			errs = append(errs, err)
		}
	}
	if g.block != 0 {
		for _, d := range defaultRoutes {
			note(unreachableReq(g.fd, unix.RTM_NEWROUTE, g.block, d))
		}
	}
	if g.shared.live.Pending {
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			note(transitionRule(g.cfg, fam).request(g.fd, unix.RTM_NEWRULE))
		}
	}
	for _, r := range g.rules {
		note(r.request(g.fd, unix.RTM_NEWRULE))
	}
	return n, errors.Join(errs...)
}

type guardKept struct {
	g      *Guard
	report func(int, error)
}

func (k guardKept) changed(typ uint16, b []byte) bool {
	if typ == unix.RTM_NEWROUTE {
		return false
	}
	k.g.shared.mu.Lock() // SetBlock changes block and rules
	defer k.g.shared.mu.Unlock()
	if typ == unix.RTM_DELROUTE {
		e, ok := parseRoute(b)
		return ok && k.g.block != 0 && e.table == k.g.block
	}
	p, ok := rulePrio(b)
	if !ok {
		return false
	}
	if k.g.shared.live.Pending && p == k.g.cfg.PriorityBase+prioTransition {
		return true
	}
	for _, r := range k.g.rules {
		if r.prio == p {
			return true
		}
	}
	return false
}

func (k guardKept) check() {
	n, err := k.g.check()
	if k.report != nil && (n > 0 || err != nil) {
		k.report(n, err)
	}
}

// request installs or deletes exactly the selectors represented by r.
func (r ruleKey) request(fd int, typ uint16) error {
	if typ == unix.RTM_DELRULE {
		_, err := removeRules(fd, r.fam, byPrio(map[uint32]ruleKey{r.prio: r}))
		return err
	}
	h := make([]byte, sizeofRuleHdr)
	h[0], h[7] = r.fam, unix.FR_ACT_TO_TBL
	if r.unreachable {
		h[7] = unix.FR_ACT_UNREACHABLE
	}
	attrs := attrU32(nil, unix.FRA_PRIORITY, r.prio)
	attrs = attrU32(attrs, unix.FRA_TABLE, r.table)
	attrs = attr(attrs, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
	if r.suppress {
		attrs = attrU32(attrs, unix.FRA_SUPPRESS_PREFIXLEN, 0)
	}
	if r.invert {
		ne.PutUint32(h[8:], fibRuleInvert)
	}
	if r.mask != 0 {
		attrs = attrU32(attrs, unix.FRA_FWMARK, r.mark)
		attrs = attrU32(attrs, unix.FRA_FWMASK, r.mask)
	}

	if r.proto != 0 {
		attrs = attr(attrs, unix.FRA_IP_PROTO, []byte{r.proto})
		pr := make([]byte, sizeofPortRange)
		ne.PutUint16(pr[0:], dnsPort)
		ne.PutUint16(pr[2:], dnsPort)
		attrs = attr(attrs, unix.FRA_DPORT_RANGE, pr)
	}
	return requestOn(fd, unix.RTM_NEWRULE, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, h, attrs)
}

// unreachableReq adds or deletes an unreachable route of dst in table.
func unreachableReq(fd int, typ uint16, table uint32, dst netip.Prefix) error {
	m := unix.RtMsg{Family: family(dst.Addr()), Dst_len: uint8(dst.Bits()), Table: unix.RT_TABLE_UNSPEC,
		Protocol: unix.RTPROT_STATIC, Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNREACHABLE}
	var attrs []byte
	if dst.Bits() > 0 {
		attrs = attr(attrs, unix.RTA_DST, dst.Addr().AsSlice())
	}
	attrs = attrU32(attrs, unix.RTA_TABLE, table)
	flags := uint16(unix.NLM_F_ACK)
	if typ == unix.RTM_NEWROUTE {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return requestOn(fd, typ, flags, msgBytes(&m), attrs)
}
