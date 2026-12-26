//go:build linux && integration

package tundrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

// Keep the same TCP stream across route splitting, a rejected native add
// and withdrawal of a second source. Both peers are real, bridged TUNs.
//
// Run it as root in a network namespace of its own: go test -tags
// integration -c ./tundrv, then ./tundrv.test -test.run
// '^TestSwitch(LiveTCP|PreferredSource)$'.
func TestSwitchLiveTCP(t *testing.T) {
	batchTCP(t, true, func(d *dev, client, server net.Conn) error {
		index := d.Index()
		local := netip.MustParsePrefix("192.0.2.2/32")
		extra := netip.MustParsePrefix("2001:db8::1/128")
		peer := netip.MustParsePrefix("192.0.2.1/32")
		network := netip.MustParsePrefix("198.51.100.0/24")
		left := netip.MustParsePrefix("198.51.100.0/25")
		right := netip.MustParsePrefix("198.51.100.128/25")
		base := tunx.Plan{Source: "base", Addresses: []netip.Prefix{local}, Routes: []tunx.Route{{Dst: peer}}}
		other := tunx.Plan{Source: "other", Addresses: []netip.Prefix{extra}, Routes: []tunx.Route{{Dst: network, Src: local.Addr()}}}
		check := func(routes []tunx.Route, hasExtra bool) error {
			ifi, err := net.InterfaceByName(d.Name())
			if err != nil {
				return err
			}
			addrs, got, err := d.ReadConfig()
			if err != nil {
				return err
			}
			if ifi.Index != index || !slices.Contains(addrs, local) || slices.Contains(addrs, extra) != hasExtra || !slices.Equal(got, routes) {
				return fmt.Errorf("index %d, addresses %v, routes %v, want %v", ifi.Index, addrs, got, routes)
			}
			data := []byte("still connected")
			return transferBatchTCP(client, server, data, make([]byte, len(data)))
		}
		if err := check(base.Routes, false); err != nil {
			return err
		}
		sw := tunx.Device(d).(tunx.Switcher)
		if _, err := sw.Switch(2, base, other); err != nil {
			return err
		}
		if err := check([]tunx.Route{{Dst: peer}, {Dst: network, Src: local.Addr()}}, true); err != nil {
			return err
		}
		other.Exclude = []netip.Prefix{left}
		if _, err := sw.Switch(3, other); err != nil {
			return err
		}
		split := []tunx.Route{{Dst: peer}, {Dst: right, Src: local.Addr()}}
		if err := check(split, true); err != nil {
			return err
		}
		// A connected route created by the new address collides with
		// the second explicit route, after the first one succeeded.
		bad := tunx.Plan{Source: "other", Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/24")}, Routes: tunx.DirectRoutes([]netip.Prefix{network, netip.MustParsePrefix("203.0.113.0/24")})}
		got, err := sw.Switch(4, bad)
		failure, ok := errors.AsType[*tunx.SwitchError](err)
		if !ok || failure.Rollback != nil || !strings.Contains(failure.Operation, "203.0.113.0/24") || got != (tunx.Applied{}) {
			return fmt.Errorf("failed commit: %+v, %w", got, err)
		}
		if err := check(split, true); err != nil {
			return err
		}
		addrs, _, err := d.ReadConfig()
		if err != nil {
			return err
		}
		if slices.Contains(addrs, bad.Addresses[0]) {
			return errors.New("staged address survived rollback")
		}
		if _, err := sw.Switch(4, tunx.Plan{Source: "other"}); err != nil {
			return err
		}
		return check(base.Routes, false)
	})
}

func TestSwitchPreferredSource(t *testing.T) {
	testkit.InNetns(t, func() (err error) {
		device, err := new(Driver).OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		d := device.(*dev)
		first := netip.MustParsePrefix("192.0.2.1/24")
		second := netip.MustParsePrefix("192.0.2.2/24")
		one := netip.MustParsePrefix("198.51.100.0/24")
		two := netip.MustParsePrefix("203.0.113.0/24")
		p := tunx.Plan{Source: "a", Addresses: []netip.Prefix{first}, Routes: []tunx.Route{{Dst: one, Src: first.Addr()}, {Dst: two, Src: first.Addr()}}}
		if _, err = d.Switch(1, p); err != nil {
			return err
		}
		old := slices.Clone(p.Routes)
		p.Addresses = []netip.Prefix{second}
		p.Routes[0].Src = second.Addr()
		p.Routes[1].Src = netip.MustParseAddr("192.0.2.99")
		_, err = d.Switch(2, p)
		failure, ok := errors.AsType[*tunx.SwitchError](err)
		if !ok || failure.Rollback != nil || !strings.Contains(failure.Operation, two.String()) {
			return fmt.Errorf("invalid preferred source: %w", err)
		}
		addrs, routes, err := d.ReadConfig()
		if err != nil {
			return err
		}
		if !slices.Equal(routes, old) || !slices.Contains(addrs, first) || slices.Contains(addrs, second) {
			return fmt.Errorf("rollback %v %v", addrs, routes)
		}
		p.Routes[1].Src = second.Addr()
		_, err = d.Switch(2, p)
		return err
	})
}
