package routedrv

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/djylb/tunx/internal/prefixes"
)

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
	root := new(prefixes.Tree)
	for _, v := range p.via {
		if v.Addr().Is4() == v4 {
			root.At(v).Via = true
		}
	}
	for _, t := range p.throw {
		if t.Addr().Is4() == v4 {
			root.At(t).Throw = true
		}
	}
	for _, d := range reserved {
		if d.Addr().Is4() == v4 {
			root.At(d).Local = true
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
				root.At(l).Local = true
				overlap = append(overlap, l)
			} else if v.Bits() <= l.Bits() {
				// Win against the native route by longest prefix. An exact
				// foreign host route cannot be displaced exclusively.
				node := root.At(l)
				if l.Bits() < l.Addr().BitLen() {
					if node.Child[0] == nil {
						node.Child[0] = new(prefixes.Tree)
					}
				}
			}
		}
	}
	zero := netip.IPv6Unspecified()
	if v4 {
		zero = netip.IPv4Unspecified()
	}
	root.Emit(netip.PrefixFrom(zero, 0), false, &out)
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
