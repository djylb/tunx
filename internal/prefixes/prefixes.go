// Package prefixes validates interface plans before they can change kernel state.
package prefixes

import (
	"errors"
	"net/netip"
	"slices"
)

// Validate accepts valid host addresses with prefix lengths and network routes.
func Validate(ps []netip.Prefix) error {
	for _, p := range ps {
		if !p.IsValid() {
			return errors.New("tunx: invalid IP prefix")
		}
	}
	return nil
}

// Networks canonicalizes route destinations without modifying the caller's slice.
func Networks(ps []netip.Prefix) ([]netip.Prefix, error) {
	if err := Validate(ps); err != nil {
		return nil, err
	}
	for i, p := range ps {
		if p != p.Masked() {
			out := slices.Clone(ps)
			for j := i; j < len(out); j++ {
				out[j] = out[j].Masked()
			}
			return out, nil
		}
	}
	return ps, nil
}
