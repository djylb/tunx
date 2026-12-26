//go:build linux

package rtnl

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
	"github.com/djylb/tunx/internal/prefixes"
)

// Rule priorities of the intercept policy (before the main table's 32766),
// per family: main without its default routes first, then every unmarked
// packet to each owner table and to the intercept table.
const (
	prioSuppress  = 11
	prioOwner     = 12
	prioIntercept = 13
	fibRuleInvert = 0x2 // FIB_RULE_INVERT
	rtnhOnlink    = 0x4 // RTNH_F_ONLINK
)

// Router manages the routing policy of one interface. In its own table, via ranges go out
// the interface (through a gateway on link, or as device routes) and
// throw ranges fall back to the main table; per family with any range,
// two rules send every packet not marked mark to that table after the
// main table's specific routes (its default routes suppressed), so marked
// sockets never take these routes.
// Only the interface's own table and the two rules are touched. Its netlink socket is opened in the calling thread's
// namespace, so Set may run on any goroutine.
type Router struct {
	policyState
	rules     map[ruleKey]bool
	plan      map[policyRoute]bool
	shared    *Rules
	w         *watch
	version   uint64
	fd, index int
	cfg       tunx.RouteConfig
	watchOnce sync.Once
	owner     bool // cfg.Table is an owner table
}

// OpenRouter binds the interface and policy sockets in the calling namespace.
// Routers from the same factory share rule references.
func OpenRouter(name string, c tunx.RouteConfig, shared *Rules) (*Router, error) {
	return openRouter(name, c, false, shared)
}

// OpenTableRouter opens the router of owner table table; a table has one
// open router at a time. It shares the suppress rule and transport peers
// of the policy; its peer exceptions are throw routes in its own table.
func OpenTableRouter(name string, c tunx.RouteConfig, table uint32, shared *Rules) (*Router, error) {
	if !c.OwnerTables.Contains(table) {
		return nil, fmt.Errorf("tunx: table %d is not an owner table", table)
	}
	c.Table = table
	return openRouter(name, c, true, shared)
}

func openRouter(name string, c tunx.RouteConfig, owner bool, shared *Rules) (*Router, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	w, err := openWatch()
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	r := &Router{owned: map[policyRoute]bool{}, shared: shared, fd: fd, w: w, index: ifi.Index, cfg: c, rules: map[ruleKey]bool{}, owner: owner}
	shared.mu.Lock()
	if owner {
		for other := range shared.routers {
			if other.owner && other.cfg.Table == c.Table {
				shared.mu.Unlock()
				_ = errors.Join(w.close(), unix.Close(fd))
				return nil, fmt.Errorf("tunx: owner table %d is in use", c.Table)
			}
		}
	}
	if !shared.initialized {
		shared.peers = slices.Clone(c.TransportPeers)
		shared.initialized = true
	}
	shared.routers[r] = true
	shared.mu.Unlock()
	return r, nil
}

// Set installs exactly via (through gw4/gw6 of the prefix's family when
// valid, else device routes) and throw, adding what is new and deleting
// what is no longer wanted; a prefix in both is thrown.
func (r *Router) Set(version uint64, via, throw []netip.Prefix, gw4, gw6 netip.Addr) (tunx.Applied, error) {
	return r.SetSourceRoutes(version, tunx.DirectRoutes(via), throw, gw4, gw6)
}

// SetSourceRoutes sets the policy and each via route's preferred source.
func (r *Router) SetSourceRoutes(version uint64, via []tunx.Route, throw []netip.Prefix, gw4, gw6 netip.Addr) (tunx.Applied, error) {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.fd <= 0 {
		return tunx.Applied{}, net.ErrClosed
	}
	if version == 0 || version < r.version {
		return tunx.Applied{}, tunx.ErrStaleVersion
	}
	via, err := ifplan.NormalizeRoutes(via)
	if err != nil {
		return tunx.Applied{}, err
	}
	throw, err = prefixes.Networks(throw)
	if err != nil {
		return tunx.Applied{}, err
	}
	want := make(map[policyRoute]bool, len(via)+len(throw))
	for _, p := range throw {
		want[policyRoute{dst: p, throw: true}] = true
	}
	for _, route := range via {
		p := route.Dst
		if want[policyRoute{dst: p, throw: true}] {
			continue
		}
		gw := gw6
		if p.Addr().Is4() {
			gw = gw4
		}
		want[policyRoute{dst: p, gateway: gw, src: route.Src}] = true
	}
	r.version, r.plan = version, want
	r.shared.planPeers()
	c, err := r.reconcile()
	return c.Applied, err
}

// planPeers gives each covered endpoint a host throw route shared by all
// interfaces. A throw resumes native lookup, following the original gateway
// even when the uplink roams. The kill switch still applies to unmarked flows.
func (rs *Rules) planPeers() {
	hosts := make(map[policyRoute]bool)
	for r := range rs.routers {
		if r.owner {
			continue
		}
		for path := range r.plan {
			if path.throw {
				continue
			}
			for _, peer := range rs.peers {
				a := peer.Addr()
				if path.dst.Contains(a) {
					hosts[policyRoute{dst: netip.PrefixFrom(a, a.BitLen()), throw: true}] = true
				}
			}
		}
	}
	rs.hosts.want = hosts
	for r := range rs.routers {
		if r.owner {
			r.want = peerThrows(r.plan, rs.peers)
			continue
		}
		r.want = r.plan
		if len(hosts) == 0 {
			continue
		}
		r.want = maps.Clone(r.plan)
		for path := range r.want {
			if hosts[policyRoute{dst: path.dst, throw: true}] {
				delete(r.want, path)
			}
		}
	}
}

// peerThrows gives an owner table a throw route for each covered peer.
func peerThrows(plan map[policyRoute]bool, peers []netip.AddrPort) map[policyRoute]bool {
	if len(peers) == 0 {
		return plan
	}
	want := maps.Clone(plan)
	for path := range plan {
		if path.throw {
			continue
		}
		for _, peer := range peers {
			a := peer.Addr()
			if path.dst.Contains(a) {
				host := netip.PrefixFrom(a, a.BitLen())
				want[policyRoute{dst: host, throw: true}] = true
				if path.dst == host {
					delete(want, path)
				}
			}
		}
	}
	return want
}

func (r *Router) peerFamily(fam uint8, c *tunx.RouteCheck) error {
	hosts := r.shared.hosts
	if len(hosts.want) == 0 && len(hosts.owned) == 0 {
		return nil
	}
	// Transfer an already owned throw to the policy. If an old exact tunnel
	// route occupies the key, verify its full identity before withdrawing it.
	for member := range r.shared.routers {
		if member.owner {
			continue
		}
		for path := range member.owned {
			if family(path.dst.Addr()) != fam || !hosts.want[policyRoute{dst: path.dst, throw: true}] {
				continue
			}
			if path.throw {
				hosts.owned[path] = true
			} else {
				snapshot, err := member.snapshot(fam)
				if err != nil {
					return err
				}
				if snapshot.routes[path] {
					if err = removed(member.route(unix.RTM_DELROUTE, path)); err != nil {
						return err
					}
				}
			}
			delete(member.owned, path)
		}
	}
	return hosts.apply(fam == unix.AF_INET, policyOps{
		read: func() (policySnapshot, error) { return r.snapshot(fam) },
		change: func(path policyRoute, add bool) error {
			typ := uint16(unix.RTM_DELROUTE)
			if add {
				typ = unix.RTM_NEWROUTE
			}
			return r.route(typ, path)
		},
	}, c)
}

// SetTransportPeers updates the claim's host exceptions. Marked sockets
// already have the guard's transport permission on Linux.
func (r *Router) SetTransportPeers(peers []netip.AddrPort) error {
	rs := r.shared
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if r.fd <= 0 {
		return net.ErrClosed
	}
	return rs.setTransportPeers(r.cfg, peers)
}

// SetTransportPeers updates the policy before any device has been opened.
func (rs *Rules) SetTransportPeers(cfg tunx.RouteConfig, peers []netip.AddrPort) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.initialized = true
	return rs.setTransportPeers(cfg, peers)
}

func (rs *Rules) setTransportPeers(cfg tunx.RouteConfig, peers []netip.AddrPort) error {
	cfg.TransportPeers = slices.Clone(peers)
	if err := cfg.Validate(); err != nil {
		return err
	}

	old := rs.peers
	apply := func(list []netip.AddrPort) error {
		rs.peers = list
		rs.planPeers()
		errs := make([]error, 0, len(rs.routers))
		for member := range rs.routers {
			_, err := member.reconcile()
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	if err := apply(slices.Concat(old, cfg.TransportPeers)); err != nil {
		return errors.Join(err, apply(old))
	}
	if err := apply(cfg.TransportPeers); err != nil {
		return errors.Join(err, apply(old))
	}
	return nil
}

// Close releases all owned items and the namespace-bound socket.
func (r *Router) Close() error {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.fd <= 0 {
		return nil
	}
	old := r.plan
	r.plan = nil
	r.shared.planPeers()
	if _, err := r.reconcile(); err != nil {
		r.plan = old
		r.shared.planPeers()
		_, restore := r.reconcile()
		return errors.Join(err, restore)
	}
	delete(r.shared.routers, r)
	err := errors.Join(r.w.close(), unix.Close(r.fd))
	r.fd = 0
	return err
}

// ruleKeys are the rules of family fam: the main table without its
// default routes (left out with tunnelLocal), then the intercept table
// for unmarked packets.
func routerRules(c tunx.RouteConfig, fam uint8) []ruleKey {
	return tableRules(c, fam, prioIntercept)
}

// tableRules are the rules of a router whose table is looked up at prio.
func tableRules(c tunx.RouteConfig, fam uint8, prio uint32) []ruleKey {
	in := ruleKey{fam: fam, prio: c.PriorityBase + prio, table: c.Table, mark: c.Mark.Value, mask: c.Mark.Mask, invert: true}
	if c.TunnelLocal {
		return []ruleKey{in}
	}
	return []ruleKey{{fam: fam, prio: c.PriorityBase + prioSuppress, table: unix.RT_TABLE_MAIN, suppress: true}, in}
}

// route adds or deletes a route of the table: a throw route, via gw on
// the interface (on link), or a device route of the interface.
func (r *Router) route(typ uint16, path policyRoute) error {
	dst, gw := path.dst, path.gateway
	m := unix.RtMsg{Family: family(dst.Addr()), Dst_len: uint8(dst.Bits()), Table: unix.RT_TABLE_UNSPEC,
		Protocol: unix.RTPROT_STATIC, Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST}
	var attrs []byte
	if dst.Bits() > 0 {
		attrs = attr(attrs, unix.RTA_DST, dst.Addr().AsSlice())
	}
	attrs = attrU32(attrs, unix.RTA_TABLE, r.cfg.Table)
	switch {
	case path.throw:
		m.Type = unix.RTN_THROW
	case gw.IsValid():
		m.Flags = rtnhOnlink
		attrs = attrU32(attrs, unix.RTA_OIF, uint32(r.index))
		attrs = attr(attrs, unix.RTA_GATEWAY, gw.AsSlice())
	default:
		m.Scope = unix.RT_SCOPE_LINK
		attrs = attrU32(attrs, unix.RTA_OIF, uint32(r.index))
	}
	if path.src.IsValid() {
		attrs = attr(attrs, unix.RTA_PREFSRC, path.src.AsSlice())
	}
	flags := uint16(unix.NLM_F_ACK)
	if typ == unix.RTM_NEWROUTE {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return requestOn(r.fd, typ, flags, msgBytes(&m), attrs)
}

// Routes reads the router's table and the main table back: via and throw
// routes of its own that are gone are installed again, as are its rules.
// Specific routes of other interfaces in the main table that overlap a via range
// (not a default route) are reported as Local.
func (r *Router) Routes() (tunx.RouteCheck, error) {
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.fd <= 0 {
		return tunx.RouteCheck{}, net.ErrClosed
	}
	return r.reconcile()
}

func (r *Router) reconcile() (tunx.RouteCheck, error) {
	c := tunx.RouteCheck{Version: r.version}
	err4 := r.reconcileFamily(unix.AF_INET, &c)
	err6 := r.reconcileFamily(unix.AF_INET6, &c)
	if err4 == nil {
		c.Applied.V4 = r.version
	}
	if err6 == nil {
		c.Applied.V6 = r.version
	}
	slices.SortFunc(c.Restored, netip.Prefix.Compare)
	slices.SortFunc(c.Local, netip.Prefix.Compare)
	return c, errors.Join(err4, err6)
}

func (r *Router) snapshot(fam uint8) (policySnapshot, error) {
	rs, err := dumpRoutes(r.fd, fam)
	if err != nil {
		return policySnapshot{}, err
	}
	s := policySnapshot{routes: map[policyRoute]bool{}}
	for _, e := range rs {
		switch {
		case e.table == unix.RT_TABLE_MAIN && e.typ == unix.RTN_UNICAST && e.dst.Bits() > 0 && e.oif != r.index:
			s.local = append(s.local, e.dst)
		case e.table == r.cfg.Table && e.protocol == unix.RTPROT_STATIC:
			if e.typ == unix.RTN_THROW || e.typ == unix.RTN_UNICAST && e.oif == r.index {
				s.routes[policyRoute{dst: e.dst, gateway: e.gateway, src: e.src, throw: e.typ == unix.RTN_THROW}] = true
			}
		}
	}
	return s, nil
}

func (r *Router) reconcileFamily(fam uint8, c *tunx.RouteCheck) error {
	if !r.owner {
		if err := r.peerFamily(fam, c); err != nil {
			return err
		}
	}
	ops := policyOps{
		read: func() (policySnapshot, error) { return r.snapshot(fam) },
		change: func(p policyRoute, add bool) error {
			typ := uint16(unix.RTM_DELROUTE)
			if add {
				typ = unix.RTM_NEWROUTE
			}
			return r.route(typ, p)
		},
	}
	err := r.apply(fam == unix.AF_INET, ops, c)
	used := false
	for p := range r.plan {
		if family(p.dst.Addr()) == fam {
			used = true
			break
		}
	}
	ruleErr := r.applyRules(fam, used, c)
	if ruleErr == nil {
		if fam == unix.AF_INET {
			c.PolicyApplied.V4 = r.version
		} else {
			c.PolicyApplied.V6 = r.version
		}
	}
	return errors.Join(err, ruleErr)
}

func (r *Router) applyRules(fam uint8, used bool, c *tunx.RouteCheck) error {
	have, readErr := policyRules(r.fd, fam)
	if readErr != nil {
		return readErr
	}
	var errs []error
	keys := r.ruleKeys(fam)
	changed := false
	for _, k := range keys {
		switch {
		case used && !r.rules[k]:
			changed = true
			if err := r.shared.acquire(r.fd, k); err != nil {
				errs = append(errs, err)
				continue
			}
			r.rules[k] = true
		case used && !have[k]:
			changed = true
			err := k.request(r.fd, unix.RTM_NEWRULE)
			if err == nil {
				c.Rules = true
			} else if !errors.Is(err, unix.EEXIST) {
				errs = append(errs, err)
			}
		case !used && r.rules[k]:
			if err := r.shared.release(r.fd, k); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(r.rules, k)
		}
	}
	if used && changed {
		found, err := policyRules(r.fd, fam)
		if err != nil {
			return errors.Join(errors.Join(errs...), err)
		}
		for _, k := range keys {
			if !found[k] {
				errs = append(errs, errors.New("tunx: routing rule missing after application"))
			}
		}
	}
	return errors.Join(errs...)
}

func (r *Router) ruleKeys(fam uint8) []ruleKey {
	if r.owner {
		return tableRules(r.cfg, fam, prioOwner)
	}
	return routerRules(r.cfg, fam)
}

func policyRules(fd int, fam uint8) (map[ruleKey]bool, error) {
	have := map[ruleKey]bool{}
	err := walkDump(fd, unix.RTM_GETRULE, unix.RTM_NEWRULE, fam, 4, func(b []byte) {
		ri, ok := parseRule(b)
		if ok {
			have[ri] = true
		}
	})
	return have, err
}

// Watch follows removals and replacements affecting the policy or its
// overlap with main-table routes. It checks
// (Routes) once they settle, handing each check to report, until ctx
// ends or the router is closed. Routes removed with a link
// going down are not reported by the kernel: the caller still checks
// after a change of the host's network. Run it once.
func (r *Router) Watch(ctx context.Context, report func(tunx.RouteCheck, error)) {
	r.watchOnce.Do(func() { r.w.run(ctx, routerKept{r, report}) })
}

type routerKept struct {
	r      *Router
	report func(tunx.RouteCheck, error)
}

func (k routerKept) changed(typ uint16, b []byte) bool {
	if typ == unix.RTM_DELRULE {
		p, ok := rulePrio(b)
		return ok && p >= k.r.cfg.PriorityBase+prioSuppress && p <= k.r.cfg.PriorityBase+prioIntercept
	}
	e, ok := parseRoute(b)
	if !ok {
		return false
	}
	r := k.r
	if typ == unix.RTM_DELROUTE && e.table == r.cfg.Table {
		return true
	}
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	for want := range r.want {
		switch {
		case e.table == unix.RT_TABLE_MAIN && e.oif != r.index && e.typ == unix.RTN_UNICAST && e.dst.Bits() > 0:
			if !want.throw && want.dst.Bits() > 0 && want.dst.Overlaps(e.dst) {
				return true
			}
		case e.table == r.cfg.Table && e.dst == want.dst:
			// Replacements may only generate RTM_NEWROUTE. Ignore the
			// matching notifications generated by our own installations.
			return e.protocol != unix.RTPROT_STATIC || (want.throw && e.typ != unix.RTN_THROW) ||
				(!want.throw && (e.typ != unix.RTN_UNICAST || e.oif != r.index || e.gateway != want.gateway))
		}
	}
	return false
}

func (k routerKept) check() {
	c, err := k.r.Routes()
	if errors.Is(err, net.ErrClosed) {
		return
	}
	k.report(c, err)
}

// routeEntry is one route of a dump.
type routeEntry struct {
	dst           netip.Prefix
	gateway, src  netip.Addr
	oif           int
	table         uint32
	typ, protocol uint8
}

// dumpRoutes reads every route of family fam (all tables).
func dumpRoutes(fd int, fam uint8) ([]routeEntry, error) {
	var out []routeEntry
	var parseErr error
	if err := walkDump(fd, unix.RTM_GETROUTE, unix.RTM_NEWROUTE, fam, 2, func(b []byte) {
		if e, ok := parseRoute(b); ok {
			out = append(out, e)
		} else {
			parseErr = unix.EBADMSG
		}
	}); err != nil {
		return nil, err
	}
	if parseErr != nil {
		return nil, parseErr
	}
	return out, nil
}

// parseRoute reads an RTM_NEWROUTE body: struct rtmsg and its attributes.
func parseRoute(b []byte) (routeEntry, bool) {
	if len(b) < unix.SizeofRtMsg {
		return routeEntry{}, false
	}
	e := routeEntry{table: uint32(b[4]), typ: b[7], protocol: b[5]}
	fam, bits := b[0], int(b[1])
	var dst netip.Addr
	for a := b[unix.SizeofRtMsg:]; len(a) != 0; {
		if len(a) < 4 {
			return routeEntry{}, false
		}
		l := int(ne.Uint16(a[0:2]))
		if l < 4 || l > len(a) {
			return routeEntry{}, false
		}
		v := a[4:l]
		switch typ := ne.Uint16(a[2:4]); typ {
		case unix.RTA_DST, unix.RTA_PREFSRC, unix.RTA_GATEWAY:
			ip, ok := netip.AddrFromSlice(v)
			if !ok || family(ip) != fam {
				return routeEntry{}, false
			}
			switch typ {
			case unix.RTA_DST:
				dst = ip
			case unix.RTA_PREFSRC:
				e.src = ip
			case unix.RTA_GATEWAY:
				e.gateway = ip
			}
		case unix.RTA_TABLE, unix.RTA_OIF:
			if len(v) != 4 {
				return routeEntry{}, false
			}
			if typ == unix.RTA_TABLE {
				e.table = ne.Uint32(v)
			} else {
				e.oif = int(ne.Uint32(v))
			}
		case unix.RTA_VIA:
			// struct rtvia has the gateway family before its address.
			if len(v) < 2 {
				return routeEntry{}, false
			}
			via, ok := netip.AddrFromSlice(v[2:])
			if !ok || uint16(family(via)) != ne.Uint16(v[:2]) {
				return routeEntry{}, false
			}
			e.gateway = via
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	if !dst.IsValid() {
		if bits != 0 {
			return routeEntry{}, false
		}
		dst = netip.IPv4Unspecified()
		if fam == unix.AF_INET6 {
			dst = netip.IPv6Unspecified()
		}
	}
	p, err := dst.Prefix(bits)
	if err != nil {
		return routeEntry{}, false
	}
	e.dst = p
	return e, true
}
