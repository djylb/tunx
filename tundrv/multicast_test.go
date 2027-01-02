//go:build linux || darwin || windows

package tundrv

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/djylb/tunx"
)

// Two devices route the same groups, each on its own interface. A unicast
// route stays exclusive, and each device removes only its own routes.
func TestMulticastOnTwoDevices(t *testing.T) {
	privileged(t, func() (err error) {
		groups := tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("239.77.77.77/32"), netip.MustParsePrefix("ff05::4d4d:4d4d/128")})
		unicast := tunx.Route{Dst: netip.MustParsePrefix("198.19.77.0/24")}
		var devices [2]*dev
		for i := range devices {
			d, openErr := new(Driver).OpenTUN(tunx.TunConfig{Name: multicastTestName(i), MTU: 1400})
			if openErr != nil {
				return openErr
			}
			devices[i] = d.(*dev)
			defer func() { err = errors.Join(err, d.Close()) }()
		}
		address := []netip.Prefix{netip.MustParsePrefix("198.18.77.2/32"), netip.MustParsePrefix("198.18.78.2/32")}
		version := uint64(0)
		set := func(i int, routes ...tunx.Route) error {
			version++
			got, err := devices[i].Configure(version, address[i:i+1], routes)
			if err == nil && got != (tunx.Applied{V4: version, V6: version}) {
				err = fmt.Errorf("applied %+v", got)
			}
			return err
		}
		has := func(step string, i int, want bool) error {
			routes, err := systemRoutes(devices[i])
			for _, g := range groups {
				if slices.Contains(routes, g) != want {
					err = errors.Join(err, fmt.Errorf("%s: device %d has %v, want group %s %v", step, i, routes, g.Dst, want))
				}
			}
			return err
		}
		if err = set(0, append(slices.Clone(groups), unicast)...); err != nil {
			return fmt.Errorf("first device: %w", err)
		}
		if err = set(1, groups...); err != nil {
			return fmt.Errorf("second device: %w", err)
		}
		if err = errors.Join(has("both", 0, true), has("both", 1, true)); err != nil {
			return err
		}
		if set(1, append(slices.Clone(groups), unicast)...) == nil {
			return errors.New("a unicast route of another device was shared")
		}
		if err = set(1, groups...); err != nil {
			return fmt.Errorf("second device without the unicast route: %w", err)
		}
		if err = errors.Join(set(0), has("first left", 0, false), has("first left", 1, true)); err != nil {
			return err
		}
		// The one that is left serves programs that name no interface.
		if err = set(1, groups...); err != nil {
			return err
		}
		for _, g := range groups {
			if !unscopedRoute(t, devices[1], g.Dst) {
				return fmt.Errorf("no general route of %s", g.Dst)
			}
		}
		return errors.Join(set(0, groups...), set(1), has("second left", 0, true), has("second left", 1, false))
	})
}
