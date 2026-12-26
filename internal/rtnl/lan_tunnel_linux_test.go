//go:build linux

package rtnl

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// Tunneling local traffic leaves out the main-table rule before
// the intercept table, and the kill switch's local-network rule, so the
// local network goes into the device (and is blocked with it).
func TestLANTunnelRules(t *testing.T) {
	for _, tl := range []bool{false, true} {
		c := testConfig(104, 105, 1, 1)
		c.TunnelLocal = tl
		ks := routerRules(c, unix.AF_INET)
		hasMain := false
		for _, k := range ks {
			hasMain = hasMain || k.prio == testBase+prioSuppress
		}
		if hasMain == tl || ks[len(ks)-1].prio != testBase+prioIntercept {
			t.Errorf("router tunnelLocal=%v: %+v", tl, ks)
		}

		local := false
		for _, gr := range blockRules(c) {
			local = local || gr.prio == testBase+prioBlockLocal
		}
		if local == tl {
			t.Errorf("guard tunnelLocal=%v: local rule %v", tl, local)
		}
	}
}

func TestLocalUpdateOrder(t *testing.T) {
	for _, local := range []bool{true, false} {
		want := []uint32{prioTransition, prioTransition, prioBlockLocal, prioBlockLocal, prioSuppress, prioSuppress}
		if !local {
			want = append(want, prioBlockLocal, prioBlockLocal)
		}
		want = append(want, prioTransition, prioTransition)
		for fail := -1; fail < len(want); fail++ {
			checkLocalUpdate(t, local, want, fail)
		}
	}
}

func checkLocalUpdate(t *testing.T, local bool, want []uint32, fail int) {
	t.Helper()
	cfg := testConfig(104, 105, 1, 1)
	cfg.TunnelLocal = !local
	rs := NewRules(cfg)
	rs.guard = &Guard{shared: rs, cfg: cfg, fd: 1, block: cfg.BlockTable, rules: blockRules(cfg)}
	have := map[ruleKey]bool{}
	for _, k := range rs.guard.rules {
		have[k] = true
	}
	for _, owner := range []bool{true, false} {
		r := &Router{shared: rs, cfg: cfg, fd: 2, rules: map[ruleKey]bool{}, owner: owner, plan: map[policyRoute]bool{}}
		if owner {
			r.cfg.Table = cfg.BlockTable + 1
		}
		rs.routers[r] = true
		for _, dst := range defaultRoutes {
			r.plan[policyRoute{dst: dst}] = true
			for _, k := range r.ruleKeys(family(dst.Addr())) {
				r.rules[k], have[k] = true, true
				rs.n[k]++
			}
		}
		r.owned = maps.Clone(r.plan)
	}
	fault := errors.New("injected")
	var log []uint32
	rs.ops = ruleOps{
		read: func(int, uint8) (map[ruleKey]bool, error) { return maps.Clone(have), nil },
		request: func(k ruleKey, _ int, typ uint16) error {
			log = append(log, k.prio-testBase)
			if len(log)-1 == fail {
				return fault
			}
			if typ == unix.RTM_NEWRULE {
				have[k] = true
			} else {
				delete(have, k)
			}
			return nil
		},
		routes: func(r *Router, fam uint8) policyOps {
			return policyOps{read: func() (policySnapshot, error) {
				if !have[transitionRule(cfg, fam)] {
					t.Fatal("unprotected route change", log)
				}
				return policySnapshot{routes: maps.Clone(r.plan)}, nil
			}}
		},
	}
	next := tunx.RoutePolicy{TunnelLocal: local}
	err := rs.UpdatePolicy(next)
	if fail >= 0 {
		if !errors.Is(err, fault) || !rs.live.Pending {
			t.Fatal(local, fail, log, err)
		}
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			if !have[transitionRule(cfg, fam)] {
				t.Fatal("lost strict guard", log)
			}
		}
		err = rs.UpdatePolicy(next)
	} else if !slices.Equal(log, want) {
		t.Fatal(local, log, want)
	}
	if err != nil || rs.live.Pending {
		t.Fatal(local, fail, log, err)
	}
	cfg.TunnelLocal = false
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		k := routerRules(cfg, fam)[0]
		if have[transitionRule(cfg, fam)] || have[k] == local || rs.n[k] != 2 && !local || rs.n[k] != 0 && local {
			t.Fatal("incorrect router references", log, rs.n)
		}
		k.prio = testBase + prioBlockLocal
		if have[k] == local || slices.Contains(rs.guard.rules, k) == local {
			t.Fatal("stale guard repair plan", log)
		}
	}
	n := len(log)
	if err = rs.UpdatePolicy(next); err != nil || len(log) != n {
		t.Fatal("repeated change", log, err)
	}
}
