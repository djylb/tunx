//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/routepolicy"
)

// errNoUplink: the host itself has no way to the peer.
var errNoUplink = errors.New("no physical route")

// Resolve against the original RIB. In particular, a previously pinned /32
// must not become its own source of truth after the uplink gateway changes.
func (p *policy) originalPath(a netip.Addr, table routeTable) (nativeRoute, error) {
	return p.cheapestPath(a, table, pathMetric)
}

func (p *policy) cheapestPath(a netip.Addr, table routeTable, metric func(nativeRoute, observedRoute) (uint64, error)) (nativeRoute, error) {
	best := -1
	var candidates []nativeRoute
	for row := range table {
		if row.Scoped || p.links[row.Link] != nil || !row.Dst.Contains(a) || table[row].marked && slices.Contains(p.log.Routes, row) {
			continue
		}
		bits := row.Dst.Bits()
		if bits > best {
			best = bits
			candidates = candidates[:0]
		}
		if bits == best {
			candidates = append(candidates, row)
		}
	}
	if len(candidates) == 0 {
		return nativeRoute{}, fmt.Errorf("tunx: transport peer %s: %w", a, errNoUplink)
	}
	chosen := candidates[0]
	if len(candidates) > 1 {
		var lowest uint64
		ambiguous := false
		for i, row := range candidates {
			cost, err := metric(row, table[row])
			if err != nil {
				return nativeRoute{}, err
			}
			switch {
			case i == 0 || cost < lowest:
				chosen, lowest, ambiguous = row, cost, false
			case cost == lowest:
				ambiguous = true
			}
		}
		if ambiguous {
			return nativeRoute{}, fmt.Errorf("tunx: ambiguous physical routes to transport peer %s", a)
		}
	}
	if table[chosen].unreachable {
		return nativeRoute{}, fmt.Errorf("tunx: transport peer %s is unreachable: %w", a, errNoUplink)
	}
	chosen.Dst = netip.PrefixFrom(a, a.BitLen())
	return chosen, nil
}

func (p *policy) covers(a netip.Addr) bool {
	for _, r := range p.links {
		for _, via := range r.plan.via {
			if via.Contains(a) {
				return true
			}
		}
	}
	return false
}

// Install physical host exceptions before publishing capturing prefixes. A
// host route already supplied by the uplink needs no journal entry. A peer
// that no uplink reaches gets its exception once one does: its sockets are
// bound to the uplink and cannot enter the tunnel meanwhile.
func (p *policy) peerRoutes(v4 bool, table routeTable, check *tunx.RouteCheck) (map[netip.Prefix]bool, error) {
	hosts := make(map[netip.Prefix]bool)
	want := make(map[nativeRoute]bool)
	for _, peer := range p.live.TransportPeers {
		a := peer.Addr()
		dst := netip.PrefixFrom(a, a.BitLen())
		if a.Is4() != v4 || hosts[dst] || !p.covers(a) {
			continue
		}
		path, err := p.originalPath(a, table)
		if errors.Is(err, errNoUplink) {
			continue
		}
		if err != nil {
			return nil, err
		}
		hosts[dst], want[path] = true, true
	}
	var stale []nativeRoute
	for _, row := range p.log.Routes {
		if row.Scoped || row.Dst.Addr().Is4() != v4 || want[row] {
			continue
		}
		// An exact tunnel route may need to give way to a new peer.
		if p.links[row.Link] != nil && !hosts[row.Dst] {
			continue
		}
		stale = append(stale, row)
	}
	removed, err := p.remove(stale...)
	if err != nil {
		return nil, err
	}
	for _, row := range removed {
		delete(table, row)
	}
	var missing []nativeRoute
	for row := range want {
		if _, exists := table[row]; !exists {
			missing = append(missing, row)
		}
	}
	if len(missing) == 0 {
		return hosts, nil
	}
	if _, err = p.add(missing...); err != nil {
		return nil, err
	}
	after, err := p.ops.read(v4, p.cfg.Table)
	if err != nil {
		return nil, err
	}
	for _, row := range missing {
		if !after[row].marked {
			return nil, fmt.Errorf("tunx: missing physical route to %s", row.Dst)
		}
		table[row] = after[row]
		check.Restored = append(check.Restored, row.Dst)
	}
	return hosts, nil
}

func (r *nativeRouter) UpdatePolicy(next tunx.RoutePolicy) error {
	p := r.p
	p.Lock()
	defer p.Unlock()
	if r.closed || p.released {
		return net.ErrClosed
	}
	return p.updatePolicy(next)
}

func updatePolicy(c tunx.RouteConfig, next tunx.RoutePolicy) error {
	p, err := active(c)
	if err != nil {
		return err
	}
	p.Lock()
	defer p.Unlock()
	if p.released {
		return net.ErrClosed
	}
	return p.updatePolicy(next)
}

// transportPolicy is the policy of c, or an empty one without a claim.
func transportPolicy(c tunx.RouteConfig) (*policy, error) {
	p, err := active(c)
	if errors.Is(err, errUnclaimed) {
		return &policy{cfg: c}, nil
	}
	return p, err
}

// transportPaths keeps what originalPath needs of the table, with the costs
// and interfaces that it otherwise asks the system for.
func transportPaths(c tunx.RouteConfig) (func(netip.Addr) (int, error), error) {
	p, err := transportPolicy(c)
	if err != nil {
		return nil, err
	}
	p.Lock()
	defer p.Unlock()
	if p.released {
		return nil, net.ErrClosed
	}
	rows, costs, indexes := make(routeTable), make(map[nativeRoute]uint64), make(map[uint64]int)
	for _, v4 := range []bool{true, false} {
		table, e := readTable(v4, c.Table)
		if e != nil {
			return nil, e
		}
		for row, seen := range table {
			if row.Scoped || p.links[row.Link] != nil || seen.marked && slices.Contains(p.log.Routes, row) {
				continue
			}
			// An interface can go away meanwhile, and its routes with it.
			if _, known := indexes[row.Link]; !known {
				if indexes[row.Link], e = transportIndex(row.Link); e != nil {
					delete(indexes, row.Link)
					continue
				}
			}
			if costs[row], e = pathMetric(row, seen); e != nil {
				continue
			}
			rows[row] = seen
		}
	}
	host := new(policy)
	return func(addr netip.Addr) (int, error) {
		row, e := host.cheapestPath(addr, rows, func(row nativeRoute, _ observedRoute) (uint64, error) { return costs[row], nil })
		if e != nil {
			return 0, e
		}
		return indexes[row.Link], nil
	}, nil
}

func transportInterface(c tunx.RouteConfig, addr netip.Addr) (int, error) {
	p, err := transportPolicy(c)
	if err != nil {
		return 0, err
	}
	p.Lock()
	defer p.Unlock()
	if p.released {
		return 0, net.ErrClosed
	}
	if zone := addr.Zone(); zone != "" {
		if i, parseErr := strconv.Atoi(zone); parseErr == nil {
			ifc, ifaceErr := net.InterfaceByIndex(i)
			if ifaceErr != nil {
				return 0, ifaceErr
			}
			zone = ifc.Name
		}
		link, linkErr := interfaceID(zone)
		if linkErr != nil {
			return 0, linkErr
		}
		if p.links[link] != nil {
			return 0, errors.New("tunx: scoped transport interface is the tunnel")
		}
		return transportIndex(link)
	}
	tbl, err := readTable(addr.Is4(), c.Table)
	if err != nil {
		return 0, err
	}
	row, err := p.originalPath(addr, tbl)
	if err != nil {
		return 0, err
	}
	return transportIndex(row.Link)
}

func (p *policy) updatePolicy(next tunx.RoutePolicy) error {
	return p.live.Update(next, routepolicy.Ops{
		Tighten: p.tighten,
		Routes: func() error {
			errs := make([]error, 0, len(p.links))
			for _, id := range sortedLinks(p) {
				_, err := p.links[id].check()
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		},
		Permit: func(peers []netip.AddrPort) error {
			if g := p.guard; g != nil {
				return p.ops.replace(&p.firewall, p, peers, g.block || p.live.Pending)
			}
			return nil
		},
		Finish: p.finish,
		Listen: p.listen,
	})
}

func (p *policy) listen(closed []tunx.Listener) error {
	if g := p.guard; g != nil {
		if err := g.install(g.block); err != nil {
			return err
		}
	}
	if len(closed) == 0 {
		return nil
	}
	return p.ops.hangUp(closed)
}

// Native kill switches deny physical LAN traffic in both modes, except to the
// local networks of the policy.
// Hold one across route replacement even for DNS-only or unguarded plans.
func (p *policy) tighten() error {
	if p.guard == nil {
		if len(p.links) == 0 {
			return nil
		}
		p.guard = &nativeGuard{p: p, temporary: true}
	}
	return p.guard.install(p.guard.block)
}

func (p *policy) finish() error {
	g := p.guard
	if g == nil || g.block {
		return nil
	}
	if g.temporary {
		if err := p.ops.closeGuard(&p.firewall, p); err != nil {
			return err
		}
		p.guard = nil
		return nil
	}
	return p.ops.replace(&p.firewall, p, p.live.TransportPeers, false)
}
