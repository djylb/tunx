package rtnl

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// The suppress rule precedes the kill switch. Removing the guard's LAN
// exception alone cannot stop it from selecting the main table. A temporary
// unreachable rule precedes both shortcuts but follows local delivery.
func transitionRule(c tunx.RouteConfig, fam uint8) ruleKey {
	return ruleKey{fam: fam, prio: c.PriorityBase + prioTransition, unreachable: true,
		mark: c.Mark.Value, mask: c.Mark.Mask, invert: true}
}

func (rs *Rules) transition(fd int, on bool) error {
	errs := make([]error, 0, 2)
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		k := transitionRule(rs.cfg, fam)
		if err := rs.setRule(fd, k, on); err != nil {
			err = fmt.Errorf("tunx: transition rule for family %d: %w", fam, err)
			if !on {
				return fmt.Errorf("tunx: guard release may be partial: %w", err)
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (rs *Rules) setRule(fd int, k ruleKey, on bool) error {
	typ := uint16(unix.RTM_DELRULE)
	if on {
		typ = unix.RTM_NEWRULE
	}
	err := rs.ops.request(k, fd, typ)
	if err != nil && (!on || !errors.Is(err, unix.EEXIST)) {
		return err
	}
	have, err := rs.ops.read(fd, k.fam)
	if err != nil {
		return err
	}
	if have[k] != on {
		return errors.New("tunx: policy rule readback mismatch")
	}
	return nil
}

func (rs *Rules) policyFD() int {
	if rs.guard != nil {
		return rs.guard.fd
	}
	for r := range rs.routers {
		return r.fd
	}
	return 0
}

func (rs *Rules) tighten() error {
	if fd := rs.policyFD(); fd != 0 {
		if err := rs.transition(fd, true); err != nil {
			return err
		}
	}
	return rs.guardLocal(false)
}

func (rs *Rules) finish() error {
	if !rs.live.TunnelLocal {
		if err := rs.guardLocal(true); err != nil {
			return err
		}
	}
	if fd := rs.policyFD(); fd != 0 {
		return rs.transition(fd, false)
	}
	return nil
}

// Drop a pending barrier with the last namespace-bound descriptor.
func (rs *Rules) detach(fd int) error {
	if rs.live.Pending && rs.policyFD() == 0 {
		return rs.transition(fd, false)
	}
	return nil
}

func (rs *Rules) guardLocal(allow bool) error {
	g := rs.guard
	if g == nil || g.block == 0 {
		return nil
	}
	cfg := rs.cfg
	cfg.TunnelLocal = false
	for _, k := range blockRules(cfg) {
		if !k.suppress {
			continue
		}
		if err := rs.setRule(g.fd, k, allow); err != nil {
			return err
		}
		if !allow {
			g.rules = slices.DeleteFunc(g.rules, func(r ruleKey) bool { return r == k })
		} else if !slices.Contains(g.rules, k) {
			g.rules = append(g.rules, k)
		}
	}
	return nil
}
