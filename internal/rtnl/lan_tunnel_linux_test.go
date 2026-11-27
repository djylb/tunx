//go:build linux

package rtnl

import (
	"testing"

	"golang.org/x/sys/unix"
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
