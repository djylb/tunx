package routedrv

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/djylb/tunx/internal/prefixes"
)

// Native tables have no throw route. Walk only branches containing a policy
// boundary, emitting the CIDRs that remain after longest-prefix selection.
type branch struct {
	child             [2]*branch
	via, throw, local bool
}

func (b *branch) at(p netip.Prefix) *branch {
	addr := p.Addr().AsSlice()
	node := b
	for i := range p.Bits() {
		bit := addr[i/8] >> (7 - i%8) & 1
		if node.child[bit] == nil {
			node.child[bit] = new(branch)
		}
		node = node.child[bit]
	}
	return node
}

func children(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(a, bits+1)
}

func (b *branch) emit(p netip.Prefix, via bool, out *[]netip.Prefix) {
	if b != nil {
		if b.local {
			return
		}
		via = (via || b.via) && !b.throw
		if b.child[0] != nil || b.child[1] != nil {
			l, r := children(p)
			b.child[0].emit(l, via, out)
			b.child[1].emit(r, via, out)
			return
		}
	}
	if via {
		if p.Bits() == 0 {
			l, r := children(p)
			*out = append(*out, l, r)
		} else {
			*out = append(*out, p)
		}
	}
}

type routePlan struct {
	via, throw []netip.Prefix
	gw4, gw6   netip.Addr
}

func newPlan(via, throw []netip.Prefix, gw4, gw6 netip.Addr) (routePlan, error) {
	if gw4.IsValid() && !gw4.Is4() || gw6.IsValid() && (!gw6.Is6() || gw6.Is4In6() || gw6.Zone() != "") {
		return routePlan{}, errors.New("tunx: wrong gateway family or zone")
	}
	v, err := prefixes.Networks(via)
	if err != nil {
		return routePlan{}, err
	}
	t, err := prefixes.Networks(throw)
	if err != nil {
		return routePlan{}, err
	}
	if gw4.IsUnspecified() {
		gw4 = netip.Addr{}
	}
	if gw6.IsUnspecified() {
		gw6 = netip.Addr{}
	}
	return routePlan{slices.Clone(v), slices.Clone(t), gw4, gw6}, nil
}

func (p routePlan) destinations(v4 bool, locals, reserved []netip.Prefix, tunnelLocal bool) (out, overlap []netip.Prefix, err error) {
	root := new(branch)
	for _, v := range p.via {
		if v.Addr().Is4() == v4 {
			root.at(v).via = true
		}
	}
	for _, t := range p.throw {
		if t.Addr().Is4() == v4 {
			root.at(t).throw = true
		}
	}
	for _, d := range reserved {
		if d.Addr().Is4() == v4 {
			root.at(d).local = true
		}
	}
	for _, l := range locals {
		if l.Bits() == 0 || l.Addr().Is4() != v4 {
			continue
		}
		for _, v := range p.via {
			if !l.Overlaps(v) {
				continue
			}
			if !tunnelLocal {
				root.at(l).local = true
				overlap = append(overlap, l)
			} else if v.Bits() <= l.Bits() {
				// Win against the native route by longest prefix. An exact
				// foreign host route cannot be displaced exclusively.
				node := root.at(l)
				if l.Bits() < l.Addr().BitLen() {
					if node.child[0] == nil {
						node.child[0] = new(branch)
					}
				}
			}
		}
	}
	zero := netip.IPv6Unspecified()
	if v4 {
		zero = netip.IPv4Unspecified()
	}
	root.emit(netip.PrefixFrom(zero, 0), false, &out)
	if tunnelLocal {
		for _, l := range locals {
			if l.Bits() == l.Addr().BitLen() && slices.Contains(out, l) {
				return nil, nil, errors.New("tunx: policy conflicts with host route " + l.String())
			}
		}
	}
	slices.SortFunc(overlap, netip.Prefix.Compare)
	return out, slices.Compact(overlap), nil
}
