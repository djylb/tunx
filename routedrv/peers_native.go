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
)

// Resolve against the original RIB. In particular, a previously pinned /32
// must not become its own source of truth after the uplink gateway changes.
func (p *policy) originalPath(a netip.Addr, table routeTable) (nativeRoute, error) {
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
		return nativeRoute{}, fmt.Errorf("tunx: no physical route to transport peer %s", a)
	}
	chosen := candidates[0]
	if len(candidates) > 1 {
		var lowest uint64
		ambiguous := false
		for i, row := range candidates {
			cost, err := pathMetric(row, table[row])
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
		return nativeRoute{}, fmt.Errorf("tunx: physical route to transport peer %s is unreachable", a)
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
// host route already supplied by the uplink needs no journal entry.
func (p *policy) peerRoutes(v4 bool, table routeTable, check *tunx.RouteCheck) (map[netip.Prefix]bool, error) {
	hosts := make(map[netip.Prefix]bool)
	want := make(map[nativeRoute]bool)
	for _, peer := range p.transportPeers {
		a := peer.Addr()
		dst := netip.PrefixFrom(a, a.BitLen())
		if a.Is4() != v4 || hosts[dst] || !p.covers(a) {
			continue
		}
		path, err := p.originalPath(a, table)
		if err != nil {
			return nil, err
		}
		hosts[dst], want[path] = true, true
	}
	for _, row := range slices.Clone(p.log.Routes) {
		if row.Scoped || row.Dst.Addr().Is4() != v4 || want[row] {
			continue
		}
		// An exact tunnel route may need to give way to a new peer.
		if p.links[row.Link] != nil && !hosts[row.Dst] {
			continue
		}
		removed, err := p.remove(row)
		if err != nil {
			return nil, err
		}
		if removed {
			delete(table, row)
		}
	}
	for row := range want {
		if _, exists := table[row]; exists {
			continue
		}
		if err := p.add(row); err != nil {
			return nil, err
		}
		after, err := p.ops.read(v4, p.cfg.Table)
		if err != nil {
			return nil, err
		}
		if !after[row].marked {
			return nil, fmt.Errorf("tunx: missing physical route to %s", row.Dst)
		}
		table[row] = after[row]
		check.Restored = append(check.Restored, row.Dst)
	}
	return hosts, nil
}

func (r *nativeRouter) SetTransportPeers(peers []netip.AddrPort) error {
	p := r.p
	p.Lock()
	defer p.Unlock()
	if r.closed || p.released {
		return net.ErrClosed
	}
	return p.setTransportPeers(peers)
}

func setTransportPeers(c tunx.RouteConfig, peers []netip.AddrPort) error {
	p, err := active(c)
	if err != nil {
		return err
	}
	p.Lock()
	defer p.Unlock()
	if p.released {
		return net.ErrClosed
	}
	return p.setTransportPeers(peers)
}

func transportInterface(c tunx.RouteConfig, addr netip.Addr) (int, error) {
	p, activeErr := active(c)
	if errors.Is(activeErr, errUnclaimed) {
		p = &policy{cfg: c}
	} else if activeErr != nil {
		return 0, activeErr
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
		link, err := interfaceID(zone)
		if err != nil {
			return 0, err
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

func (p *policy) setTransportPeers(peers []netip.AddrPort) error {
	cfg := p.cfg
	cfg.TransportPeers = slices.Clone(peers)
	if err := cfg.Validate(); err != nil {
		return err
	}
	old := p.transportPeers
	// Keep both sets of physical host routes while the firewall switches.
	// The old permissions stay usable until the new routes are verified.
	staged := slices.Concat(old, cfg.TransportPeers)
	routes := func(list []netip.AddrPort) error {
		p.transportPeers = list
		errs := make([]error, 0, len(p.links))
		for _, id := range sortedLinks(p) {
			_, err := p.links[id].check()
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	permit := func(list []netip.AddrPort) error {
		if p.guard == nil {
			return nil
		}
		return p.guard.firewall.replace(p, list, p.guard.block)
	}
	if err := routes(staged); err != nil {
		return errors.Join(err, routes(old))
	}
	if err := permit(cfg.TransportPeers); err != nil {
		return errors.Join(err, permit(old), routes(old))
	}
	if err := routes(cfg.TransportPeers); err != nil {
		return errors.Join(err, routes(staged), permit(old), routes(old))
	}
	return nil
}
