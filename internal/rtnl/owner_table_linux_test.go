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

// TestOwnerTableInNetns: an owner table takes its ranges ahead of the
// policy's table and leaves the rest to it; marked sockets skip both;
// Routes reads the owner table back from the kernel and restores what was
// removed; Close withdraws its routes and rule and may be repeated; Sweep
// removes what an owner table left after a crash.
func TestOwnerTableInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		var addrs = []string{"10.9.0.1/24", "10.8.0.1/24"}
		for i, name := range []string{"t-ot1", "t-ot2"} {
			f, ifi, err := newTAP(name)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			if err := LinkUp(ifi.Index); err != nil {
				return err
			}
			c := &IfConfig{Index: ifi.Index}
			if err := c.Bind(); err != nil {
				return err
			}
			defer c.Close()
			if _, err := c.Set(1, []netip.Prefix{netip.MustParsePrefix(addrs[i])}, nil); err != nil {
				return err
			}
		}
		const mark = 0x77
		cfg := testConfig(110, 111, mark, 0xff)
		cfg.OwnerTables = tunx.TableRange{First: 120, Count: 4}
		if err := cfg.Validate(); err != nil {
			return err
		}
		shared := NewRules(cfg)
		primary, err := shared.OpenRouter("t-ot1")
		if err != nil {
			return err
		}
		defer func() { _ = primary.Close() }()
		if _, err := primary.Set(1, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			return err
		}
		if _, err := shared.OpenTableRouter("t-ot2", 110); err == nil {
			return errors.New("opened the policy table as an owner table")
		}
		owner, err := shared.OpenTableRouter("t-ot2", 121)
		if err != nil {
			return err
		}
		if _, err := shared.OpenTableRouter("t-ot1", 121); err == nil {
			return errors.New("opened a second router of an owner table")
		}
		host := netip.MustParsePrefix("10.40.1.5/32")
		if a, err := owner.Set(1, []netip.Prefix{host}, nil, netip.Addr{}, netip.Addr{}); err != nil || a.V4 != 1 {
			return fmt.Errorf("owner set: %+v, %w", a, err)
		}
		want := map[string]string{"10.40.1.5": "10.8.0.1", "10.40.1.6": "10.9.0.1"}
		for dst, src := range want {
			if got, err := source(dst, 0); err != nil || got != netip.MustParseAddr(src) {
				return fmt.Errorf("%s from %v, want %s (%w)", dst, got, src, err)
			}
		}
		if got, _ := source("10.40.1.5", mark); got == netip.MustParseAddr("10.8.0.1") {
			return errors.New("a marked socket took the owner table")
		}
		// A transport peer in an owner range keeps the host's path.
		if err := shared.UpdatePolicy(tunx.RoutePolicy{TransportPeers: []netip.AddrPort{netip.AddrPortFrom(host.Addr(), 443)}}); err != nil {
			return err
		}
		// The throws of both tables resume the host's lookup, which has
		// no route here.
		if got, err := source("10.40.1.5", 0); err == nil {
			return fmt.Errorf("peer took a tunnel route from %v", got)
		}
		if err := shared.UpdatePolicy(tunx.RoutePolicy{}); err != nil {
			return err
		}
		if got, err := source("10.40.1.5", 0); err != nil || got != netip.MustParseAddr("10.8.0.1") {
			return fmt.Errorf("owner route not back after the peer left: %v (%w)", got, err)
		}
		// Readback reflects the kernel: a route removed from outside is
		// reported and installed again.
		if err := owner.route(unix.RTM_DELROUTE, policyRoute{dst: host}); err != nil {
			return err
		}
		ck, err := owner.Routes()
		if err != nil || !slices.Equal(ck.Restored, []netip.Prefix{host}) || ck.Applied.V4 != 1 {
			return fmt.Errorf("owner readback: %+v, %w", ck, err)
		}
		if err := owner.Close(); err != nil {
			return err
		}
		if err := owner.Close(); err != nil {
			return fmt.Errorf("repeated close: %w", err)
		}
		if got, err := source("10.40.1.5", 0); err != nil || got != netip.MustParseAddr("10.9.0.1") {
			return fmt.Errorf("withdrawn owner still routes: %v (%w)", got, err)
		}
		if ok, err := hasRule(unix.AF_INET, testBase+prioOwner); err != nil || ok {
			return fmt.Errorf("closed owner left its rule (%w)", err)
		}
		if ok, err := hasRule(unix.AF_INET, testBase+prioSuppress); err != nil || !ok {
			return fmt.Errorf("owner close took the primary's suppress rule (%w)", err)
		}
		// A crashed owner leaves its rule and routes: Sweep removes them.
		left, err := NewRules(cfg).OpenTableRouter("t-ot2", 123)
		if err != nil {
			return err
		}
		if _, err := left.Set(1, []netip.Prefix{host}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			return err
		}
		_ = errors.Join(left.w.close(), unix.Close(left.fd))
		left.fd = 0
		if err := primary.Close(); err != nil {
			return err
		}
		// Somebody else took the last tables since: only rules are removed.
		rules, routes, err := SweepWithin(cfg, tunx.TableRange{First: 110, Count: 13}.Contains)
		if err != nil || rules == 0 || routes != 0 {
			return fmt.Errorf("sweep within the first tables: %d rules, %d routes, %w", rules, routes, err)
		}
		rules, routes, err = Sweep(cfg)
		if err != nil || rules != 0 || routes == 0 {
			return fmt.Errorf("sweep: %d rules, %d routes, %w", rules, routes, err)
		}
		if n, err := bandRules(); err != nil || n != 0 {
			return fmt.Errorf("%d rules left in the band (%w)", n, err)
		}
		if got, err := source("10.40.1.5", 0); err == nil && got == netip.MustParseAddr("10.8.0.1") {
			return errors.New("swept owner table still routes")
		}
		return nil
	})
}
