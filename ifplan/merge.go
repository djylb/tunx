package ifplan

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/prefixes"
)

func updateSources(current map[string]tunx.Plan, updates []tunx.Plan) (map[string]tunx.Plan, error) {
	next := make(map[string]tunx.Plan, len(current)+len(updates))
	maps.Copy(next, current)
	seen := make(map[string]bool, len(updates))
	for _, p := range updates {
		if strings.TrimSpace(p.Source) == "" || seen[p.Source] {
			return nil, fmt.Errorf("tunx: empty or repeated source %q", p.Source)
		}
		seen[p.Source] = true
		if len(p.Addresses)+len(p.Routes)+len(p.Exclude)+len(p.DNS) == 0 {
			delete(next, p.Source)
			continue
		}
		p.Addresses = slices.Clone(p.Addresses)
		p.Routes = slices.Clone(p.Routes)
		p.Exclude = slices.Clone(p.Exclude)
		p.DNS = slices.Clone(p.DNS)
		next[p.Source] = p
	}
	return next, nil
}

func validHost(a netip.Addr) bool {
	return a.IsValid() && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast() && a.Zone() == ""
}

// Merge checks a complete set of sources without touching a device. It
// returns the effective direct routes with exclusions already subtracted.
// The result has no source and can be used by platform VPN providers.
func Merge(plans ...tunx.Plan) (tunx.Plan, error) {
	sources, err := updateSources(nil, plans)
	if err != nil {
		return tunx.Plan{}, err
	}
	return merge(sources, nil)
}

// Remember who supplied each address the driver will have to delete.
// An empty owner denotes an address inherited from Configure.
func (s *State) addressSources() map[netip.Addr]string {
	owners := make(map[netip.Addr]string, len(s.addrs))
	for _, a := range s.addrs {
		owners[a.Addr()] = ""
	}
	for _, name := range slices.Sorted(maps.Keys(s.sources)) {
		for _, a := range s.sources[name].Addresses {
			if _, ok := owners[a.Addr()]; ok {
				owners[a.Addr()] = name
			}
		}
	}
	return owners
}

func merge(sources map[string]tunx.Plan, owned map[netip.Addr]string) (tunx.Plan, error) {
	var out tunx.Plan
	var dnsOwner string
	addresses := make(map[netip.Addr]int)
	var addressOwners, routeOwners []string
	routes := make(map[netip.Prefix]int)
	names := slices.Sorted(maps.Keys(sources))
	for _, name := range names {
		p := sources[name]
		for i, a := range p.Addresses {
			if !a.IsValid() || !validHost(a.Addr()) {
				return tunx.Plan{}, fmt.Errorf("tunx: %q address[%d]: %v", name, i, a)
			}
			if j, ok := addresses[a.Addr()]; ok {
				if out.Addresses[j] != a {
					return tunx.Plan{}, &tunx.ConflictError{Source: name, Other: addressOwners[j], Item: "address " + a.Addr().String()}
				}
				continue
			}
			addresses[a.Addr()] = len(out.Addresses)
			out.Addresses = append(out.Addresses, a)
			addressOwners = append(addressOwners, name)
		}
		if len(p.DNS) > 0 {
			for i, a := range p.DNS {
				if !validHost(a) || slices.Contains(p.DNS[:i], a) {
					return tunx.Plan{}, fmt.Errorf("tunx: %q DNS[%d]: invalid or duplicate %v", name, i, a)
				}
			}
			if dnsOwner != "" && !slices.Equal(out.DNS, p.DNS) {
				return tunx.Plan{}, &tunx.ConflictError{Source: name, Other: dnsOwner, Item: "DNS"}
			}
			dnsOwner, out.DNS = name, p.DNS
		}
		var v4, v6 prefixes.Tree
		for i, e := range p.Exclude {
			if !e.IsValid() || e.Addr().Is4In6() {
				return tunx.Plan{}, fmt.Errorf("tunx: %q exclusion[%d]: %v", name, i, e)
			}
			root := &v4
			if e.Addr().Is6() {
				root = &v6
			}
			root.At(e).Local = true
		}
		var parts []netip.Prefix
		for i, r := range p.Routes {
			if !validRoute(r) || r.Dst.Addr().Is4In6() {
				return tunx.Plan{}, fmt.Errorf("tunx: %q route[%d]: %v", name, i, r)
			}
			root := &v4
			if r.Dst.Addr().Is6() {
				root = &v6
			}
			parts = parts[:0]
			root.Except(r.Dst.Masked(), &parts)
			for _, dst := range parts {
				if j, ok := routes[dst]; ok {
					if out.Routes[j].Src != r.Src {
						return tunx.Plan{}, &tunx.ConflictError{Source: name, Other: routeOwners[j], Item: "preferred source for " + dst.String()}
					}
					continue
				}
				routes[dst] = len(out.Routes)
				out.Routes = append(out.Routes, tunx.Route{Dst: dst, Src: r.Src})
				routeOwners = append(routeOwners, name)
			}
		}
	}
	// Removing an address can also delete routes with that preferred
	// source, including an otherwise unchanged route of a different owner.
	for i, r := range out.Routes {
		other, wasOwned := owned[r.Src]
		_, retained := addresses[r.Src]
		if wasOwned && !retained {
			item := fmt.Sprintf("withdrawal of preferred source %s for %s", r.Src, r.Dst)
			if other == "" {
				return tunx.Plan{}, fmt.Errorf("tunx: %q requires %s for %s", routeOwners[i], r.Src, r.Dst)
			}
			return tunx.Plan{}, &tunx.ConflictError{Source: routeOwners[i], Other: other, Item: item}
		}
	}
	// A hole in one source cannot silently punch a hole in another.
	// Addresses with a subnet also imply connected routes on the device.
	for _, name := range names {
		for _, e := range sources[name].Exclude {
			for j, r := range out.Routes {
				if e.Overlaps(r.Dst) {
					return tunx.Plan{}, &tunx.ConflictError{Source: name, Other: routeOwners[j], Item: fmt.Sprintf("exclusion %s and route %s", e.Masked(), r.Dst)}
				}
			}
			for j, a := range out.Addresses {
				if a.Bits() < a.Addr().BitLen() && e.Overlaps(a) {
					return tunx.Plan{}, &tunx.ConflictError{Source: name, Other: addressOwners[j], Item: fmt.Sprintf("exclusion %s and connected network %s", e.Masked(), a.Masked())}
				}
			}
		}
	}
	return out, nil
}
