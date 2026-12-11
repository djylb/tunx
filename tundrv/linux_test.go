//go:build linux

package tundrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func TestLinuxTUNInNetns(t *testing.T) {
	testkit.InNetns(t, func() (err error) {
		var driver Driver
		d, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
		if err != nil {
			return err
		}
		dev := d.(*dev)
		defer func() {
			err = errors.Join(err, dev.Close())
			if _, lookupErr := net.InterfaceByName(dev.Name()); lookupErr == nil {
				err = errors.Join(err, errors.New("TUN still exists after close"))
			}
		}()
		if dev.Layer() != tunx.L3 || dev.MTU() != 1400 {
			return fmt.Errorf("opened layer %d with MTU %d", dev.Layer(), dev.MTU())
		}
		addr := netip.MustParsePrefix("192.0.2.1/32")
		route := netip.MustParsePrefix("198.51.100.0/24")
		got, err := dev.Configure(1, []netip.Prefix{addr}, []tunx.Route{{Dst: route}})
		if err != nil {
			return err
		}
		if got != (tunx.Applied{V4: 1, V6: 1}) {
			return fmt.Errorf("unexpected applied versions %+v", got)
		}
		if err := dev.SetMTU(1280); err != nil {
			return err
		}
		if dev.MTU() != 1280 {
			return fmt.Errorf("updated MTU %d", dev.MTU())
		}
		_, err = dev.Configure(2, nil, nil)
		return err
	})
}

func TestLinuxTUNPreferredSourcesInNetns(t *testing.T) {
	testkit.InNetns(t, func() (err error) {
		var driver Driver
		d, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
		if err != nil {
			return err
		}
		dev := d.(tunx.SourceDevice)
		defer func() { err = errors.Join(err, dev.Close()) }()
		v4a := netip.MustParsePrefix("192.0.2.1/32")
		v4b := netip.MustParsePrefix("192.0.2.2/32")
		v6a := netip.MustParsePrefix("2001:db8::1/128")
		v6b := netip.MustParsePrefix("2001:db8::2/128")
		want := []tunx.Route{
			{Dst: netip.MustParsePrefix("198.51.100.0/24"), Src: v4a.Addr()},
			{Dst: netip.MustParsePrefix("203.0.113.0/24"), Src: v4b.Addr()},
			{Dst: netip.MustParsePrefix("2001:db8:1::/64"), Src: v6a.Addr()},
			{Dst: netip.MustParsePrefix("2001:db8:2::/64"), Src: v6b.Addr()},
		}
		apply := func(v uint64, addresses []netip.Prefix, routes []tunx.Route) error {
			got, err := dev.Configure(v, addresses, routes)
			if err != nil || got != (tunx.Applied{V4: v, V6: v}) {
				return fmt.Errorf("configure %d: %+v: %w", v, got, err)
			}
			gotAddrs, gotRoutes, err := dev.ReadConfig()
			if err != nil {
				return err
			}
			if len(gotRoutes) != len(routes) {
				return fmt.Errorf("readback %d: %v, %v", v, gotAddrs, gotRoutes)
			}
			for _, a := range []netip.Prefix{v4a, v4b, v6a, v6b} {
				if slices.Contains(gotAddrs, a) != slices.Contains(addresses, a) {
					return fmt.Errorf("address %s has an unexpected state in %v", a, gotAddrs)
				}
			}
			for _, r := range routes {
				if !slices.Contains(gotRoutes, r) {
					return fmt.Errorf("missing route %+v in %+v", r, gotRoutes)
				}
			}
			return nil
		}
		if err := apply(1, []netip.Prefix{v4a, v4b, v6a, v6b}, want); err != nil {
			return err
		}
		want[0].Src, want[2].Src = v4b.Addr(), v6b.Addr()
		if err := apply(2, []netip.Prefix{v4b, v6b}, want); err != nil {
			return err
		}
		return apply(3, nil, nil)
	})
}
