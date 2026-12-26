//go:build linux

package rtnl

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

// TestRouterRoutesInNetns: Routes reads the policy back: nothing to do
// while it is intact; routes, a throw route and rules removed from
// outside are installed again and reported, and the flows take them
// again; an on-link range of another interface overlapping a via range
// is reported as Local.
func TestRouterRoutesInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		f, ifi, err := newTAP("t-rr1")
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		g, gi, err := newTAP("t-rr2")
		if err != nil {
			return err
		}
		defer func() { _ = g.Close() }()
		if err := errors.Join(LinkUp(ifi.Index), LinkUp(gi.Index)); err != nil {
			return err
		}
		c := IfConfig{Index: ifi.Index}
		if err := c.Bind(); err != nil {
			return err
		}
		defer c.Close()
		lan := IfConfig{Index: gi.Index}
		if err := lan.Bind(); err != nil {
			return err
		}
		defer lan.Close()
		if _, err := c.Set(1, []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")}, nil); err != nil {
			return err
		}
		if _, err := lan.Set(1, []netip.Prefix{netip.MustParsePrefix("10.30.1.1/24")}, nil); err != nil {
			return err
		}
		const table, mark, mask = 101, 0x77, 0xff
		r, err := NewRules(testConfig(table, table+1, mark, mask)).OpenRouter("t-rr1")
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		via := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
		thr := netip.MustParsePrefix("10.20.5.0/24")
		if _, err := r.Set(1, via, []netip.Prefix{thr}, netip.Addr{}, netip.Addr{}); err != nil {
			return err
		}
		local := []netip.Prefix{netip.MustParsePrefix("10.30.1.0/24")}
		ck, err := r.Routes()
		if err != nil {
			return err
		}
		if len(ck.Restored) != 0 || ck.Rules || !slices.Equal(ck.Local, local) {
			return fmt.Errorf("intact policy: %+v", ck)
		}
		// Someone else removes a route, the throw route and the rules.
		if err := errors.Join(r.route(unix.RTM_DELROUTE, policyRoute{dst: via[0]}), r.route(unix.RTM_DELROUTE, policyRoute{dst: thr, throw: true}),
			routerRules(r.cfg, unix.AF_INET)[1].request(r.fd, unix.RTM_DELRULE)); err != nil {
			return err
		}
		if src, err := source("10.20.1.1", 0); err == nil && src == netip.MustParseAddr("10.9.0.1") {
			return errors.New("still routed after the removal")
		}
		ck, err = r.Routes()
		if err != nil {
			return err
		}
		if !slices.Equal(ck.Restored, []netip.Prefix{via[0], thr}) || !ck.Rules || !slices.Equal(ck.Local, local) {
			return fmt.Errorf("after removal: %+v", ck)
		}
		if src, err := source("10.20.1.1", 0); err != nil || src != netip.MustParseAddr("10.9.0.1") {
			return fmt.Errorf("not routed again: %v %w", src, nonNil(err))
		}
		if src, err := source("10.30.1.9", 0); err != nil || src != netip.MustParseAddr("10.30.1.1") {
			return fmt.Errorf("the local range left the host's route: %v %w", src, nonNil(err))
		}
		ck, err = r.Routes()
		if err != nil || len(ck.Restored) != 0 || ck.Rules {
			return fmt.Errorf("second check: %+v %w", ck, nonNil(err))
		}
		return nil
	})
}

// An exact IPv6 via route must change into a /128 throw and back. A foreign
// route occupying a new endpoint's key makes rotation fail in the kernel.
func TestPeerHostRollbackInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		f, link, err := newTAP("peer-v6")
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if err = LinkUp(link.Index); err != nil {
			return err
		}
		cfg := testConfig(116, 117, 1, 1)
		first := netip.MustParseAddrPort("[2001:db8:44::1]:443")
		second := netip.MustParseAddrPort("[2001:db8:44::2]:443")
		host := func(a netip.AddrPort) policyRoute {
			return policyRoute{dst: netip.PrefixFrom(a.Addr(), 128), throw: true}
		}
		cfg.TransportPeers = []netip.AddrPort{first}
		r, err := NewRules(cfg).OpenRouter(link.Name)
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		if _, err = r.Set(1, []netip.Prefix{netip.MustParsePrefix("2001:db8:44::/64"), host(first).dst}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			return err
		}
		if err = r.route(unix.RTM_NEWROUTE, policyRoute{dst: host(second).dst, throw: true}); err != nil {
			return err
		}
		if err = r.UpdatePolicy(tunx.RoutePolicy{TransportPeers: []netip.AddrPort{second}}); !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("expected peer collision: %w", err)
		}
		snapshot, err := r.snapshot(unix.AF_INET6)
		if err != nil || !snapshot.routes[host(first)] || !snapshot.routes[host(second)] {
			return fmt.Errorf("rollback removed a host exception: %w", err)
		}
		if err = r.route(unix.RTM_DELROUTE, policyRoute{dst: host(second).dst, throw: true}); err != nil {
			return err
		}
		if err = r.UpdatePolicy(tunx.RoutePolicy{TransportPeers: []netip.AddrPort{second}}); err != nil {
			return err
		}
		snapshot, err = r.snapshot(unix.AF_INET6)
		if err != nil || snapshot.routes[host(first)] || !snapshot.routes[policyRoute{dst: host(first).dst}] || !snapshot.routes[host(second)] {
			return fmt.Errorf("rotated IPv6 routes: %+v, %w", snapshot, err)
		}
		return nil
	})
}
