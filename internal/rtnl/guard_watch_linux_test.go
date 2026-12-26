//go:build linux

package rtnl

import (
	"errors"
	"fmt"
	"github.com/djylb/tunx"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx/internal/testkit"
)

// TestGuardWatchInNetns: a kill switch rule and route removed from
// outside are installed again on the rtnetlink events alone and
// reported, so unmarked traffic stays blocked; Close removes everything
// without a report of its own removals.
func TestGuardWatchInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		f, ifi, err := newTAP("t-gw0")
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if err := LinkUp(ifi.Index); err != nil {
			return err
		}
		c := IfConfig{Index: ifi.Index}
		if err := c.Bind(); err != nil {
			return err
		}
		defer c.Close()
		if _, err := c.Set(1, []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}, nil); err != nil {
			return err
		}
		// The host's default route: what the kill switch keeps unmarked
		// traffic off.
		if err := routeReq(0, unix.RTM_NEWROUTE, ifi.Index, tunx.Route{Dst: netip.MustParsePrefix("0.0.0.0/0")}); err != nil {
			return err
		}
		const table, block, mark = 104, 105, 0x10
		type rep struct {
			n   int
			err error
		}
		reports := make(chan rep, 8)
		cGuard := testConfig(table, block, mark, 0xffffffff)
		cGuard.Report = func(n int, err error) { reports <- rep{n, err} }
		g, err := NewRules(cGuard).OpenGuard(true)
		if err != nil {
			return err
		}
		if ok, derr := routable("203.0.113.8", 9, 0); ok {
			_ = g.Close()
			return fmt.Errorf("unmarked traffic not blocked (dial: %w)", nonNil(derr))
		}
		var killRule ruleKey
		for _, r := range g.rules {
			if r.prio == testBase+prioBlock && r.fam == unix.AF_INET {
				killRule = r
			}
		}
		if err := errors.Join(killRule.request(g.fd, unix.RTM_DELRULE),
			unreachableReq(g.fd, unix.RTM_DELROUTE, block, netip.MustParsePrefix("::/0"))); err != nil {
			_ = g.Close()
			return err
		}
		select {
		case r := <-reports:
			if r.err != nil || r.n != 2 {
				_ = g.Close()
				return fmt.Errorf("report: %+v", r)
			}
		case <-time.After(5 * time.Second):
			_ = g.Close()
			return errors.New("no reinstall reported")
		}
		if ok, derr := routable("203.0.113.8", 9, 0); ok {
			_ = g.Close()
			return fmt.Errorf("unmarked traffic not blocked again (dial: %w)", nonNil(derr))
		}
		_ = g.Close() // returns after the watch ended: no report can follow
		select {
		case r := <-reports:
			return fmt.Errorf("reported its own removal: %+v", r)
		default:
		}
		if ok, derr := routable("203.0.113.8", 9, 0); !ok {
			return fmt.Errorf("still blocked after Close: %w", nonNil(derr))
		}
		return nil
	})
}
