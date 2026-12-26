//go:build linux

package rtnl

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

const testBase = 17000

func testConfig(table, block, mark, mask uint32) tunx.RouteConfig {
	return tunx.RouteConfig{Table: table, BlockTable: block, PriorityBase: testBase, Mark: tunx.Mark{Value: mark, Mask: mask}}
}

// bandRules counts the rules of both families in the program's band.
func bandRules() (int, error) {
	fd, err := socket()
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	n := 0
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		rs, err := dump(fd, unix.RTM_GETRULE, unix.RTM_NEWRULE, fam)
		if err != nil {
			return 0, err
		}
		for _, b := range rs {
			if p, ok := rulePrio(b); ok && p >= testBase && p < testBase+tunx.RoutePriorityCount {
				n++
			}
		}
	}
	return n, nil
}

func policyRulesForTest(fam uint8) (map[ruleKey]bool, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	return policyRules(fd, fam)
}

// hasRule reports a rule of family fam at prio.
func hasRule(fam uint8, prio uint32) (bool, error) {
	fd, err := socket()
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	rs, err := dump(fd, unix.RTM_GETRULE, unix.RTM_NEWRULE, fam)
	if err != nil {
		return false, err
	}
	for _, b := range rs {
		if p, ok := rulePrio(b); ok && p == prio {
			return true, nil
		}
	}
	return false, nil
}

// TestClaimSweepInNetns: a second Claim of the
// namespace is refused while the first is held and succeeds once it is
// released (the kernel drops it with the process); Sweep removes what a
// crashed run left — kill switch rules and routes of the configured mark, the
// intercept rules — and nothing else.
func TestClaimSweepInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		const table, block = 104, 105
		c := testConfig(table, block, 0x20, 0xff)
		release, err := Claim(c)
		if err != nil {
			return err
		}
		otherCfg := testConfig(106, 107, 1, 1)
		if _, err := Claim(otherCfg); !errors.Is(err, fs.ErrExist) {
			release()
			return errors.New("a second claim was granted")
		}
		otherCfg.PriorityBase += tunx.RoutePriorityCount
		independent, err := Claim(otherCfg)
		if err != nil {
			return err
		}
		defer independent()
		release()
		release2, err := Claim(c)
		if err != nil {
			return fmt.Errorf("claim after release: %w", err)
		}
		defer release2()

		// A crashed run with this mark: its guard (kill switch on)
		// is left as it was; so is an unrelated rule outside the band.
		g, err := NewRules(c).OpenGuard(true)
		if err != nil {
			return err
		}
		g.stop()
		<-g.ended
		_ = g.w.close()
		_ = unix.Close(g.fd)
		g.fd = 0
		outside := ruleKey{fam: unix.AF_INET, prio: 1234, table: unix.RT_TABLE_MAIN, suppress: true}
		foreign := ruleKey{fam: unix.AF_INET, prio: testBase + prioBlock, table: block, invert: true, mark: 0x10, mask: 0xff}
		if err := errors.Join(outside.request(0, unix.RTM_NEWRULE), foreign.request(0, unix.RTM_NEWRULE)); err != nil {
			return err
		}
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			for _, r := range routerRules(c, fam) {
				if err := r.request(0, unix.RTM_NEWRULE); err != nil {
					return err
				}
			}
		}
		if n, err := bandRules(); err != nil || n != 21 {
			return fmt.Errorf("left behind: %d rules (%w)", n, err)
		}
		rules, routes, err := Sweep(c)
		if err != nil || rules != 20 || routes != 2 {
			return fmt.Errorf("swept %d rules %d routes: %w%s", rules, routes, err, netState())
		}
		if n, err := bandRules(); err != nil || n != 1 {
			return fmt.Errorf("after sweep: %d rules (%w)", n, err)
		}
		found, err := policyRulesForTest(unix.AF_INET)
		if err != nil || !found[foreign] {
			return fmt.Errorf("foreign rule lost: %w", nonNil(err))
		}
		if ok, err := hasRule(unix.AF_INET, 1234); err != nil || !ok {
			return fmt.Errorf("a rule outside the band was swept (%w)", err)
		}
		// A new guard with the kill switch installs on the swept band.
		g2, err := NewRules(testConfig(table, block, 0x10, 0xffffffff)).OpenGuard(true)
		if err != nil {
			return err
		}
		_ = g2.Close()
		return nil
	})
}

// TestGuardSetBlockInNetns: turning the kill switch off and on
// changes only its own rules and routes; the DNS capture rules stay in
// place the whole time, so no switch opens a window without them.
func TestGuardSetBlockInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		const table, block, mark = 104, 105, 0x10
		g, err := NewRules(testConfig(table, block, mark, 0xffffffff)).OpenGuard(true)
		if err != nil {
			return err
		}
		defer func() { _ = g.Close() }()
		dns := func() error {
			for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
				if ok, err := hasRule(fam, testBase+prioDNS); err != nil || !ok {
					return fmt.Errorf("DNS capture rule missing (%w)%s", err, netState())
				}
			}
			return nil
		}
		for _, on := range []bool{false, true, false} {
			if err := g.SetBlock(on); err != nil {
				return err
			}
			if err := dns(); err != nil {
				return err
			}
			ok, err := hasRule(unix.AF_INET, testBase+prioBlock)
			if err != nil || ok != on {
				return fmt.Errorf("kill switch rule %v with block %v (%w)", ok, on, err)
			}
		}
		return nil
	})
}

// TestRouterSharedRulesInNetns: the Routers of two devices share
// the policy's rules; closing one keeps them for the other, the last
// removes them.
func TestRouterSharedRulesInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		shared := NewRules(testConfig(104, 105, 0x10, 0xffffffff))
		var routers []*Router
		defer func() {
			for _, r := range routers {
				_ = r.Close()
			}
		}()
		routes := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
		for i, name := range []string{"t-sh0", "t-sh1"} {
			f, ifi, err := newTAP(name)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			if err := LinkUp(ifi.Index); err != nil {
				return err
			}
			r, err := shared.OpenRouter(name)
			if err != nil {
				return err
			}
			routers = append(routers, r)
			if i != 0 {
				// R1 already installed this prefix via a different interface.
				// An EEXIST response cannot acknowledge R2's route.
				if got, applyErr := r.Set(1, routes[:1], nil, netip.Addr{}, netip.Addr{}); applyErr == nil || got.V4 != 0 {
					return fmt.Errorf("acknowledged another router's route: %+v, %w", got, nonNil(applyErr))
				}
			}
			if _, err := r.Set(2, routes[i:i+1], nil, netip.Addr{}, netip.Addr{}); err != nil {
				return err
			}
		}
		_ = routers[0].Close()
		if ok, err := hasRule(unix.AF_INET, testBase+prioIntercept); err != nil || !ok {
			return fmt.Errorf("one Router's close removed the other's rule (%w)", err)
		}
		_ = routers[1].Close()
		if ok, err := hasRule(unix.AF_INET, testBase+prioIntercept); err != nil || ok {
			return fmt.Errorf("the last Router left its rule (%w)", err)
		}
		return nil
	})
}
