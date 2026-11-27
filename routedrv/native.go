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
	"slices"
	"sync"

	"github.com/djylb/tunx"
)

// Link is an ifindex on Darwin and a NET_LUID on Windows.
type nativeRoute struct {
	Link    uint64       `json:"link"`
	Dst     netip.Prefix `json:"dst"`
	Gateway netip.Addr   `json:"gateway"`
	Scoped  bool         `json:"scoped"`
}

type observedRoute struct {
	marked        bool
	localDelivery bool // addresses delivered by the host stack before unicast routing
}
type routeTable map[nativeRoute]observedRoute

type metricBackup struct {
	Link      uint64 `json:"link"`
	V4        bool   `json:"v4"`
	Metric    uint32 `json:"metric"`
	Automatic uint8  `json:"automatic"`
}

type journal struct {
	Table   uint32         `json:"table"`
	Routes  []nativeRoute  `json:"routes"`
	Metrics []metricBackup `json:"metrics"`
	Anchor  bool           `json:"anchor"`
}

type policy struct {
	sync.Mutex
	cfg      tunx.RouteConfig
	store    policyStore
	log      journal
	links    map[uint64]*nativeRouter
	guard    *nativeGuard
	released bool
}

var claims = struct {
	sync.Mutex
	active map[uint32]*policy
}{active: make(map[uint32]*policy)}

func supported() (bool, string) { return true, "" }

func claim(c tunx.RouteConfig) (func(), Swept, error) {
	if err := c.Validate(); err != nil {
		return nil, Swept{}, err
	}
	claims.Lock()
	defer claims.Unlock()
	if claims.active[c.PriorityBase] != nil {
		return nil, Swept{}, fs.ErrExist
	}
	store, err := lockPolicy(c.PriorityBase)
	if err != nil {
		return nil, Swept{}, err
	}
	p := &policy{cfg: c, store: store, links: make(map[uint64]*nativeRouter)}
	swept, err := p.recover()
	if err != nil {
		store.close()
		return nil, swept, err
	}
	claims.active[c.PriorityBase] = p
	return sync.OnceFunc(func() {
		claims.Lock()
		defer claims.Unlock()
		p.Lock()
		defer p.Unlock()
		p.released = true
		delete(claims.active, c.PriorityBase)
		store.close()
	}), swept, nil
}

func (p *policy) save() error {
	b, err := json.Marshal(p.log)
	if err != nil {
		return err
	}
	return p.store.write(b)
}

func (p *policy) recover() (Swept, error) {
	var swept Swept
	b, err := p.store.read()
	if errors.Is(err, fs.ErrNotExist) {
		p.log.Table = p.cfg.Table
		return swept, nil
	}
	if err != nil {
		return swept, err
	}
	if err = json.Unmarshal(b, &p.log); err != nil {
		return swept, err
	}
	// Keep the guard in force until the routes and interface metrics are back.
	for len(p.log.Routes) > 0 {
		row := p.log.Routes[len(p.log.Routes)-1]
		removed, e := p.remove(row)
		if e != nil {
			return swept, e
		}
		if removed {
			swept.Routes++
		}
	}
	for len(p.log.Metrics) > 0 {
		if err = p.restoreMetric(p.log.Metrics[len(p.log.Metrics)-1]); err != nil {
			return swept, err
		}
	}
	if p.log.Anchor {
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

func active(c tunx.RouteConfig) (*policy, error) {
	claims.Lock()
	defer claims.Unlock()
	p := claims.active[c.PriorityBase]
	if p == nil || p.cfg.Table != c.Table || p.cfg.BlockTable != c.BlockTable {
		return nil, errors.New("tunx: acquire the matching route policy claim first")
	}
	return p, nil
}

func router(c tunx.RouteConfig) (tunx.RouterFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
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
		link, err := interfaceID(name)
		if err != nil {
			return nil, err
		}
		if _, exists := p.links[link]; exists {
			return nil, fs.ErrExist
		}
		r := &nativeRouter{p: p, link: link, name: name, local: c.TunnelLocal, done: make(chan struct{})}
		p.links[link] = r
		if p.guard != nil {
			if err = p.guard.install(p.guard.block); err != nil {
				delete(p.links, link)
				return nil, err
			}
		}
		return r, nil
	}, nil
}

type nativeRouter struct {
	p             *policy
	link          uint64
	name          string
	local, closed bool
	version       uint64
	plan          routePlan
	done          chan struct{}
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
	return check.Applied, err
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
	before, err := readTable(v4, p.cfg.Table)
	if err != nil {
		return err
	}
	var locals, reserved []netip.Prefix
	for row, observed := range before {
		if observed.localDelivery {
			reserved = append(reserved, row.Dst)
		} else if row.Link != r.link && !row.Scoped {
			locals = append(locals, row.Dst)
		}
	}
	dst, overlap, err := r.plan.destinations(v4, locals, reserved, r.local)
	if err != nil {
		return err
	}
	c.Local = append(c.Local, overlap...)
	if len(dst) != 0 {
		id, e := interfaceID(r.name)
		if e != nil {
			return e
		}
		if id != r.link {
			return net.ErrClosed
		}
	}
	if err = p.setMetric(r.link, v4, len(dst) != 0); err != nil {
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
	scopeDefaults(p, v4, before, want)
	var errs []error
	for _, row := range slices.Clone(p.log.Routes) {
		if (row.Link == r.link || row.Scoped) && row.Dst.Addr().Is4() == v4 && !want[row] {
			removed, e := p.remove(row)
			if e != nil {
				errs = append(errs, e)
			} else if removed {
				delete(before, row)
			}
		}
	}
	competing := competingGateways(before, want, gw)
	var added []nativeRoute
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
		if !owned {
			p.log.Routes = append(p.log.Routes, row)
			if err = p.save(); err != nil {
				p.log.Routes = p.log.Routes[:len(p.log.Routes)-1]
				return errors.Join(errors.Join(errs...), err)
			}
		}
		if err = changeRoute(row, true, p.cfg.Table); err != nil {
			errs = append(errs, err)
			if errors.Is(err, fs.ErrExist) {
				errs = append(errs, p.forget(row))
			}
			continue
		}
		added = append(added, row)
	}
	after, err := readTable(v4, p.cfg.Table)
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

func (p *policy) forget(row nativeRoute) error {
	old := p.log.Routes
	p.log.Routes = slices.DeleteFunc(slices.Clone(old), func(r nativeRoute) bool { return row == r })
	if err := p.save(); err != nil {
		p.log.Routes = old
		return err
	}
	return nil
}

// Re-read the full key and marker immediately before a destructive change.
// Retain the journal entry until removal is confirmed.
func (p *policy) remove(row nativeRoute) (bool, error) {
	table, err := readTable(row.Dst.Addr().Is4(), p.log.Table)
	if err != nil {
		return false, err
	}
	if !table[row].marked {
		return false, p.forget(row)
	}
	if err = changeRoute(row, false, p.log.Table); err != nil {
		return false, err
	}
	table, err = readTable(row.Dst.Addr().Is4(), p.log.Table)
	if err != nil {
		return false, err
	}
	if table[row].marked {
		return false, fmt.Errorf("tunx: route %s still present", row.Dst)
	}
	return true, p.forget(row)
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
	r.plan = routePlan{}
	if _, err := r.check(); err != nil {
		return err
	}

	delete(p.links, r.link)
	if p.guard != nil {
		if err := p.guard.install(p.guard.block); err != nil {
			p.links[r.link] = r
			return err
		}
	}
	r.closed = true
	close(r.done)
	return nil
}

type nativeGuard struct {
	p             *policy
	peers         []netip.AddrPort
	firewall      firewall
	block, closed bool
}

func guard(c tunx.RouteConfig) (tunx.GuardFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	peers := slices.Clone(c.TransportPeers)
	return func(block bool) (tunx.Guard, error) {
		p, err := active(c)
		if err != nil {
			return nil, err
		}
		p.Lock()
		defer p.Unlock()
		if p.released {
			return nil, net.ErrClosed
		}
		if p.guard != nil {
			return nil, fs.ErrExist
		}
		g := &nativeGuard{p: p, peers: peers}
		if err = g.install(block); err != nil {
			return nil, errors.Join(err, g.firewall.close(p))
		}
		p.guard = g
		return g, nil
	}, nil
}

func (g *nativeGuard) install(block bool) error {
	if err := g.firewall.replace(g.p, g.peers, block); err != nil {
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
	return g.install(block)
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
	if err := g.firewall.close(g.p); err != nil {
		return err
	}
	g.closed = true
	g.p.guard = nil
	return nil
}

func sortedLinks(p *policy) []uint64 { return slices.Sorted(maps.Keys(p.links)) }

func (r *nativeRouter) Watch(ctx context.Context, report func(tunx.RouteCheck, error)) {
	watchRoutes(ctx, r, report)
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
