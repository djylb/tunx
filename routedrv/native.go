//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/routepolicy"
)

// Link is an ifindex on Darwin and a NET_LUID on Windows.
type nativeRoute struct {
	Link    uint64       `json:"link"`
	Dst     netip.Prefix `json:"dst"`
	Gateway netip.Addr   `json:"gateway"`
	Scoped  bool         `json:"scoped"`
}

type observedRoute struct {
	metric        uint32
	marked        bool
	unreachable   bool
	localDelivery bool // addresses delivered by the host stack before unicast routing
}
type routeTable map[nativeRoute]observedRoute

type metricBackup struct {
	GUID      string `json:"guid"`
	Link      uint64 `json:"link"`
	Metric    uint32 `json:"metric"`
	Automatic uint8  `json:"automatic"`
	V4        bool   `json:"v4"`
}

type journal struct {
	Routes   []nativeRoute   `json:"routes"`
	Metrics  []metricBackup  `json:"metrics"`
	Firewall firewallJournal `json:"firewall"`
	Table    uint32          `json:"table"`
	Anchor   bool            `json:"anchor"`
}

type nativeOps struct {
	read           func(bool, uint32) (routeTable, error)
	change         func(nativeRoute, bool, uint32) error
	linkID         func(string) (uint64, error)
	metric         func(*policy, uint64, bool, bool) error
	replace        func(*firewall, *policy, []netip.AddrPort, bool) error
	closeGuard     func(*firewall, *policy) error
	hangUp         func([]tunx.Listener) error
	scopedDefaults bool
}

type policy struct {
	sync.Mutex
	ops          nativeOps
	cfg          tunx.RouteConfig
	writeJournal func([]byte) error
	store        policyStore
	log          journal
	links        map[uint64]*nativeRouter
	guard        *nativeGuard
	firewall     firewall
	live         routepolicy.State
	// failed is the last check error reported; a repeat is not.
	failed   string
	released bool
}

var claims = struct {
	sync.Mutex
	active map[uint32]*policy
}{active: make(map[uint32]*policy)}

func supported() (bool, string) { return true, "" }

func recoverWithin(c tunx.RouteConfig, _ tunx.TableRange) (Swept, error) { return Recover(c) }

// openPolicy locks the policy and reads what its last owner wrote down.
func openPolicy(c tunx.RouteConfig) (*policy, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	store, err := lockPolicy(c.PriorityBase)
	if err != nil {
		return nil, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	p := &policy{cfg: c, live: routepolicy.State{RoutePolicy: c.RoutePolicy}, store: store, writeJournal: store.write, links: make(map[uint64]*nativeRouter)}
	p.ops = nativeOps{
		replace: (*firewall).replace, closeGuard: (*firewall).close,
		read: readTable, change: changeRoute, linkID: interfaceID, hangUp: hangUp,
		metric: (*policy).setMetric, scopedDefaults: runtime.GOOS == "darwin",
	}
	if err = p.load(); err != nil {
		return nil, errors.Join(err, store.close())
	}
	return p, nil
}

func claim(c tunx.RouteConfig, keep bool) (func(), Swept, error) {
	claims.Lock()
	defer claims.Unlock()
	if claims.active[c.PriorityBase] != nil {
		return nil, Swept{}, fs.ErrExist
	}
	p, err := openPolicy(c)
	if err != nil {
		return nil, Swept{}, err
	}
	store := p.store
	swept, err := p.takeOver(keep)
	if err != nil {
		return nil, swept, errors.Join(err, store.close())
	}
	claims.active[c.PriorityBase] = p
	return func() {
		p.Lock()
		if p.released {
			p.Unlock()
			return
		}
		p.released = true
		for _, r := range p.links {
			r.finish()
		}
		_, cleanupErr := p.sweep(p.guard != nil && p.guard.held)
		if p.guard != nil {
			p.guard.closed = true
			p.guard = nil
		}
		claims.Lock()
		cleanupErr = errors.Join(cleanupErr, store.close())
		delete(claims.active, c.PriorityBase)
		claims.Unlock()
		p.Unlock()
		if cleanupErr != nil && c.Report != nil {
			c.Report(0, cleanupErr)
		}
	}, swept, nil
}

func (p *policy) save() error {
	b, err := json.Marshal(p.log)
	if err != nil {
		return err
	}
	return p.writeJournal(b)
}

func (p *policy) load() error {
	b, err := p.store.read()
	if errors.Is(err, fs.ErrNotExist) {
		p.log.Table = p.cfg.Table
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &p.log)
}

// takeOver clears what the last owner left. A kept block is renewed in one
// step, without the devices and peers of that owner, and is in force until the
// first guard of this claim takes its place.
func (p *policy) takeOver(keep bool) (Swept, error) {
	keep = keep && p.blocked()
	if keep {
		p.firewall.adopt(p)
		p.guard = &nativeGuard{p: p, block: true, held: true}
		if err := p.guard.install(true); err != nil {
			return Swept{}, err
		}
	}
	return p.sweep(keep)
}

// blocked reports whether the last owner left a block.
func (p *policy) blocked() bool { return p.log.Anchor && p.log.Firewall.Block }

func blockKept(c tunx.RouteConfig) (bool, error) {
	p, err := openPolicy(c)
	if err != nil {
		return false, err
	}
	return p.blocked(), p.store.close()
}

func recoverFailOpen(c tunx.RouteConfig) (Swept, error) {
	p, err := openPolicy(c)
	if err != nil {
		return Swept{}, err
	}
	// The hosts behind this one wait for the way back: it goes first.
	if err = p.failOpen(); err != nil {
		return Swept{}, errors.Join(err, p.store.close())
	}
	swept, err := p.sweep(p.log.Firewall.remains())
	return swept, errors.Join(err, p.store.close())
}

// sweep removes everything, except the rules of a block to keep.
func (p *policy) sweep(keep bool) (Swept, error) {
	var swept Swept
	// Keep the guard in force until the routes and interface metrics are back.
	rows := slices.Clone(p.log.Routes)
	slices.Reverse(rows)
	removed, err := p.remove(rows...)
	swept.Routes = len(removed)
	if err != nil {
		return swept, err
	}
	var errs []error
	for _, m := range slices.Backward(slices.Clone(p.log.Metrics)) {
		if err := p.restoreMetric(m); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return swept, err
	}
	if p.log.Anchor && !keep {
		count, e := flushAnchor(p)
		if e != nil {
			return swept, e
		}
		p.log.Anchor = false
		swept.Rules += count
	}
	p.log.Table = p.cfg.Table
	return swept, p.save()
}

var errUnclaimed = errors.New("tunx: acquire the route policy claim first")

func active(c tunx.RouteConfig) (*policy, error) {
	claims.Lock()
	defer claims.Unlock()
	p := claims.active[c.PriorityBase]
	if p == nil {
		return nil, errUnclaimed
	}
	if !sameConfig(p.cfg, c) {
		return nil, errors.New("tunx: acquire the matching route policy claim first")
	}
	return p, nil
}

func router(c tunx.RouteConfig) (tunx.RouterFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	return func(name string) (tunx.Router, error) {
		p, err := active(c)
		if err != nil {
			return nil, err
		}
		p.Lock()
		defer p.Unlock()
		if p.released {
			return nil, net.ErrClosed
		}
		link, err := p.ops.linkID(name)
		if err != nil {
			return nil, err
		}
		if _, exists := p.links[link]; exists {
			return nil, fs.ErrExist
		}
		r := &nativeRouter{p: p, link: link, name: name, done: make(chan struct{})}
		p.links[link] = r
		if p.guard != nil {
			if err = p.guard.install(p.guard.block); err != nil {
				delete(p.links, link)
				return nil, errors.Join(err, p.guard.install(p.guard.block))
			}
		}
		r.detach = p.live.Attach(link, r.ownedRoutes)
		return r, nil
	}, nil
}

type nativeRouter struct {
	p         *policy
	link      uint64
	name      string
	closed    bool
	version   uint64
	plan      routePlan
	done      chan struct{}
	detach    func()
	installed map[nativeRoute]bool
}

// The journal is written before the system call. Only a successful add
// by this router can establish ownership, and a missing marker ends it.
func (r *nativeRouter) read(v4 bool) (routeTable, error) {
	table, err := r.p.ops.read(v4, r.p.cfg.Table)
	if err == nil {
		for row := range r.installed {
			if row.Dst.Addr().Is4() == v4 && !table[row].marked {
				delete(r.installed, row)
			}
		}
	}
	return table, err
}

func (r *nativeRouter) ownedRoutes() []netip.Prefix {
	p := r.p
	p.Lock()
	defer p.Unlock()
	if r.closed || p.released || p.links[r.link] != r || len(r.installed) == 0 {
		return nil
	}
	id, err := p.ops.linkID(r.name)
	if err != nil {
		return nil
	}
	if id != r.link {
		clear(r.installed)
		return nil
	}
	var routes []netip.Prefix
	for _, v4 := range []bool{true, false} {
		table, err := r.read(v4)
		if err != nil {
			continue
		}
		for _, row := range p.log.Routes {
			if row.Dst.Addr().Is4() == v4 && r.installed[row] && table[row].marked {
				routes = append(routes, row.Dst)
			}
		}
	}
	return routes
}

func (r *nativeRouter) Set(version uint64, via, throw []netip.Prefix, gw4, gw6 netip.Addr) (tunx.Applied, error) {
	r.p.Lock()
	defer r.p.Unlock()
	if r.closed || r.p.released {
		return tunx.Applied{}, net.ErrClosed
	}
	if version == 0 || version < r.version {
		return tunx.Applied{}, tunx.ErrStaleVersion
	}
	plan, err := newPlan(via, throw, gw4, gw6)
	if err != nil {
		return tunx.Applied{}, err
	}
	r.plan, r.version = plan, version
	check, err := r.check()
	if err != nil {
		return tunx.Applied{}, err
	}
	return check.Applied, nil
}

func (r *nativeRouter) Routes() (tunx.RouteCheck, error) {
	r.p.Lock()
	defer r.p.Unlock()
	if r.closed || r.p.released {
		return tunx.RouteCheck{}, net.ErrClosed
	}
	return r.check()
}

func (r *nativeRouter) check() (tunx.RouteCheck, error) {
	c := tunx.RouteCheck{Version: r.version}
	v4 := r.family(true, &c)
	if v4 == nil {
		c.Applied.V4 = r.version
	}
	v6 := r.family(false, &c)
	if v6 == nil {
		c.Applied.V6 = r.version
	}
	slices.SortFunc(c.Restored, netip.Prefix.Compare)
	c.Restored = slices.Compact(c.Restored)
	return c, errors.Join(v4, v6)
}

func (r *nativeRouter) family(v4 bool, c *tunx.RouteCheck) error {
	p := r.p
	before, err := r.read(v4)
	if err != nil {
		return err
	}
	hosts, err := p.peerRoutes(v4, before, c)
	if err != nil {
		return err
	}
	var locals, reserved []netip.Prefix
	for row, observed := range before {
		if hosts[row.Dst] {
			continue
		}
		if observed.localDelivery {
			reserved = append(reserved, row.Dst)
		} else if row.Link != r.link && !row.Scoped {
			locals = append(locals, row.Dst)
		}
	}
	dst, overlap, err := r.plan.destinations(v4, locals, reserved, p.live.TunnelLocal)
	if err != nil {
		return err
	}
	dst = slices.DeleteFunc(dst, func(d netip.Prefix) bool { return hosts[d] })
	c.Local = append(c.Local, overlap...)
	if len(dst) != 0 {
		id, e := p.ops.linkID(r.name)
		if e != nil {
			return e
		}
		if id != r.link {
			clear(r.installed)
			return net.ErrClosed
		}
	}
	if err = p.ops.metric(p, r.link, v4, len(dst) != 0); err != nil {
		return err
	}
	gw := r.plan.gw6
	if v4 {
		gw = r.plan.gw4
	}
	want := make(map[nativeRoute]bool, len(dst))
	for _, d := range dst {
		want[nativeRoute{Link: r.link, Dst: d, Gateway: gw}] = true
	}
	if p.ops.scopedDefaults {
		scopeDefaults(p, v4, before, want)
	}
	var errs []error
	var stale, missing []nativeRoute
	for _, row := range p.log.Routes {
		if (row.Link == r.link || row.Scoped) && row.Dst.Addr().Is4() == v4 && !want[row] {
			stale = append(stale, row)
		}
	}
	removed, err := p.remove(stale...)
	if err != nil {
		errs = append(errs, err)
	}
	for _, row := range removed {
		delete(before, row)
	}
	competing := competingGateways(before, want, gw)
	for row := range want {
		if competing[row] {
			continue
		}
		have, exists := before[row]
		owned := slices.Contains(p.log.Routes, row)
		if exists {
			if !have.marked || !owned {
				errs = append(errs, fmt.Errorf("tunx: foreign route %s on interface %d", row.Dst, row.Link))
			}
			continue
		}
		missing = append(missing, row)
	}
	added, err := p.add(missing...)
	if err != nil {
		errs = append(errs, err)
	}
	for _, row := range added {
		if !row.Scoped && !row.Gateway.IsValid() && row.Link == r.link {
			if r.installed == nil {
				r.installed = make(map[nativeRoute]bool)
			}
			r.installed[row] = true
		}
	}
	after, err := r.read(v4)
	if err != nil {
		return errors.Join(errors.Join(errs...), err)
	}
	competing = competingGateways(after, want, gw)
	for row := range want {
		if competing[row] {
			errs = append(errs, fmt.Errorf("tunx: competing gateway for %s on interface %d", row.Dst, row.Link))
		}
		if !after[row].marked {
			errs = append(errs, fmt.Errorf("tunx: route %s missing after application", row.Dst))
		}
	}
	for _, row := range added {
		if after[row].marked && !row.Scoped {
			c.Restored = append(c.Restored, row.Dst)
		}
	}
	return errors.Join(errs...)
}

// Give sockets bound to the original uplink an explicit scoped default while
// any router captures that family. A scoped default supplied by the host
// takes precedence and remains outside our ownership.
func scopeDefaults(p *policy, v4 bool, before routeTable, want map[nativeRoute]bool) {
	used := false
	for _, r := range p.links {
		for _, prefix := range r.plan.via {
			if prefix.Addr().Is4() == v4 {
				used = true
				break
			}
		}
	}
	if !used {
		return
	}
	for row := range before {
		if row.Scoped || row.Dst.Bits() != 0 || p.links[row.Link] != nil {
			continue
		}
		row.Scoped = true
		foreign := false
		for scoped, observed := range before {
			if scoped.Scoped && scoped.Link == row.Link && scoped.Dst == row.Dst && (!observed.marked || !slices.Contains(p.log.Routes, scoped)) {
				foreign = true
				break
			}
		}
		if !foreign {
			want[row] = true
		}
	}
}

// IP Helper permits distinct next hops with an otherwise identical route
// key. Presence alone would incorrectly verify a plan with a competing path.
func competingGateways(table routeTable, want map[nativeRoute]bool, gw netip.Addr) map[nativeRoute]bool {
	conflicts := make(map[nativeRoute]bool)
	for row := range table {
		if row.Scoped || row.Gateway == gw {
			continue
		}
		row.Gateway = gw
		if want[row] {
			conflicts[row] = true
		}
	}
	return conflicts
}

// add writes all rows down before the first change, with one write for all of
// them: each reaches the disk. It returns the rows it has added.
func (p *policy) add(rows ...nativeRoute) ([]nativeRoute, error) {
	old := p.log.Routes
	known := make(map[nativeRoute]bool, len(old))
	for _, row := range old {
		known[row] = true
	}
	fresh := slices.DeleteFunc(slices.Clone(rows), func(row nativeRoute) bool { return known[row] })
	if len(fresh) != 0 {
		p.log.Routes = slices.Concat(old, fresh)
		if err := p.save(); err != nil {
			p.log.Routes = old
			return nil, err
		}
	}
	var added, foreign []nativeRoute
	var errs []error
	for _, row := range rows {
		err := p.ops.change(row, true, p.cfg.Table)
		switch {
		case err == nil:
			added = append(added, row)
			continue
		case errors.Is(err, fs.ErrExist):
			foreign = append(foreign, row)
		}
		errs = append(errs, err)
	}
	return added, errors.Join(errors.Join(errs...), p.forget(foreign...))
}

func (p *policy) forget(rows ...nativeRoute) error {
	if len(rows) == 0 {
		return nil
	}
	gone := make(map[nativeRoute]bool, len(rows))
	for _, row := range rows {
		gone[row] = true
		if r := p.links[row.Link]; r != nil {
			delete(r.installed, row)
		}
	}
	old := p.log.Routes
	p.log.Routes = slices.DeleteFunc(slices.Clone(old), func(row nativeRoute) bool { return gone[row] })
	if err := p.save(); err != nil {
		p.log.Routes = old
		return err
	}
	return nil
}

// remove reads the full keys and markers again right before the destructive
// changes, and keeps each journal entry until the removal is confirmed. It
// returns the rows it has removed; those that were gone are forgotten.
func (p *policy) remove(rows ...nativeRoute) ([]nativeRoute, error) {
	var removed, gone []nativeRoute
	var errs []error
	for _, v4 := range []bool{true, false} {
		var changed []nativeRoute
		of := slices.DeleteFunc(slices.Clone(rows), func(row nativeRoute) bool { return row.Dst.Addr().Is4() != v4 })
		if len(of) == 0 {
			continue
		}
		table, err := p.ops.read(v4, p.log.Table)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, row := range of {
			if !table[row].marked {
				gone = append(gone, row)
			} else if err = p.ops.change(row, false, p.log.Table); err != nil {
				errs = append(errs, err)
			} else {
				changed = append(changed, row)
			}
		}
		if len(changed) == 0 {
			continue
		}
		if table, err = p.ops.read(v4, p.log.Table); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, row := range changed {
			if table[row].marked {
				errs = append(errs, fmt.Errorf("tunx: route %s still present", row.Dst))
			} else {
				removed = append(removed, row)
			}
		}
	}
	if err := p.forget(slices.Concat(gone, removed)...); err != nil {
		return nil, errors.Join(errors.Join(errs...), err)
	}
	return removed, errors.Join(errs...)
}

func (r *nativeRouter) Close() error {
	p := r.p
	p.Lock()
	defer p.Unlock()
	if r.closed {
		return nil
	}
	if p.released {
		return net.ErrClosed
	}
	old := r.plan
	rollback := func(cause error) error {
		r.plan = old
		_, restore := r.check()
		return errors.Join(cause, restore)
	}
	r.plan = routePlan{}
	if _, err := r.check(); err != nil {
		return rollback(err)
	}

	delete(p.links, r.link)
	if p.guard != nil {
		if err := p.guard.install(p.guard.block); err != nil {
			p.links[r.link] = r
			return rollback(errors.Join(err, p.guard.install(p.guard.block)))
		}
	}
	if err := p.firewall.unlink(p, r.link); err != nil {
		p.links[r.link] = r
		return rollback(err)
	}
	r.finish()
	return nil
}

func (r *nativeRouter) finish() {
	r.closed = true
	if r.detach != nil {
		r.detach()
	}
	close(r.done)
}

type nativeGuard struct {
	p                        *policy
	block, closed, temporary bool
	held                     bool // the block of an earlier owner
}

func guard(c tunx.RouteConfig) (tunx.GuardFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	return func(block bool) (tunx.Guard, error) {
		p, err := active(c)
		if err != nil {
			return nil, err
		}
		g, err := p.openGuard(block)
		if err != nil {
			return nil, err
		}
		return g, nil
	}, nil
}

func (p *policy) openGuard(block bool) (*nativeGuard, error) {
	p.Lock()
	defer p.Unlock()
	if p.released {
		return nil, net.ErrClosed
	}
	if g := p.guard; g != nil {
		if !g.held {
			return nil, fs.ErrExist
		}
		if err := g.install(block); err != nil {
			return nil, err // it still blocks
		}
		g.held = false
		return g, nil
	}
	g := &nativeGuard{p: p}
	if err := g.install(block); err != nil {
		return nil, errors.Join(err, p.ops.closeGuard(&p.firewall, p))
	}
	p.guard = g
	return g, nil
}

func (g *nativeGuard) install(block bool) error {
	if err := g.p.ops.replace(&g.p.firewall, g.p, g.p.live.TransportPeers, block || g.p.live.Pending); err != nil {
		return err
	}
	g.block = block
	return nil
}

func (g *nativeGuard) SetBlock(block bool) error {
	g.p.Lock()
	defer g.p.Unlock()
	if g.closed || g.p.released {
		return net.ErrClosed
	}
	if err := g.install(block); err != nil {
		return errors.Join(err, g.install(g.block))
	}
	return nil
}

func (g *nativeGuard) Close() error {
	g.p.Lock()
	defer g.p.Unlock()
	if g.closed {
		return nil
	}
	if g.p.released {
		return net.ErrClosed
	}
	if err := g.p.ops.closeGuard(&g.p.firewall, g.p); err != nil {
		return err
	}
	g.closed = true
	g.p.guard = nil
	return nil
}

func sortedLinks(p *policy) []uint64 { return slices.Sorted(maps.Keys(p.links)) }

func (r *nativeRouter) Watch(ctx context.Context, report func(tunx.RouteCheck, error)) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		watchGuard(ctx, r.done, ticker.C, r.checkGuard)
	}()
	watchRoutes(ctx, r, report)
	cancel()
	<-done
}

func watchGuard(ctx context.Context, closed <-chan struct{}, ticks <-chan time.Time, check func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-closed:
			return
		case <-ticks:
			check()
		}
	}
}

func (r *nativeRouter) checkGuard() {
	p := r.p
	p.Lock()
	if r.closed || p.guard == nil && !p.firewall.steers() {
		p.Unlock()
		return
	}
	restored := 0
	intact, err := p.firewall.intact(p)
	if err == nil && !intact {
		if g := p.guard; g != nil {
			err = g.install(g.block)
		} else {
			err = p.firewall.repair(p)
		}
		if err == nil {
			restored = 1
		}
	}
	if err == nil {
		err = p.firewall.fault()
	}
	if err == nil {
		p.failed = ""
	} else if msg := err.Error(); msg != p.failed {
		p.failed = msg
	} else {
		err = nil // reported already
	}
	report := p.cfg.Report
	p.Unlock()
	if report != nil && (err != nil || restored != 0) {
		report(restored, err)
	}
}

func ipVersion(network string) (bool, error) {
	switch network {
	case "tcp4", "udp4":
		return true, nil
	case "tcp6", "udp6":
		return false, nil
	default:
		return false, fmt.Errorf("tunx: unsupported socket network %q", network)
	}
}
