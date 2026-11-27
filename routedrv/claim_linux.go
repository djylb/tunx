package routedrv

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

type linuxPolicyID struct {
	namespace uint64
	priority  uint32
}
type linuxPolicy struct {
	cfg   tunx.RouteConfig
	rules *rtnl.Rules
}

var linuxClaims = struct {
	sync.Mutex
	policies map[linuxPolicyID]linuxPolicy
}{policies: make(map[linuxPolicyID]linuxPolicy)}

func policyID(base uint32) (linuxPolicyID, error) {
	var ns unix.Stat_t
	err := unix.Stat("/proc/thread-self/ns/net", &ns)
	return linuxPolicyID{ns.Ino, base}, err
}

func claimedLinux(c tunx.RouteConfig) (tunx.RouteConfig, *rtnl.Rules, error) {
	id, err := policyID(c.PriorityBase)
	if err != nil {
		return c, nil, err
	}
	linuxClaims.Lock()
	defer linuxClaims.Unlock()
	if p, ok := linuxClaims.policies[id]; ok {
		if !sameConfig(p.cfg, c) {
			return c, nil, errors.New("tunx: routing configuration differs from claim")
		}
		return p.cfg, p.rules, nil
	}
	return c, nil, errors.New("tunx: acquire the matching route policy claim first")
}
