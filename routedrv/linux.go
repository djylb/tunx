//go:build linux

package routedrv

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

func router(c tunx.RouteConfig) (tunx.RouterFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	return func(name string) (tunx.Router, error) {
		rules, err := claimedLinux(c)
		if err != nil {
			return nil, err
		}
		r, err := rules.OpenRouter(name)
		if err != nil {
			return nil, err
		}
		return r, nil
	}, nil
}

func tableRouter(c tunx.RouteConfig) (tunx.TableRouterFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.OwnerTables.Count == 0 {
		return nil, errors.New("tunx: no owner tables reserved")
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	return func(name string, table uint32) (tunx.Router, error) {
		if !c.OwnerTables.Contains(table) {
			return nil, fmt.Errorf("tunx: table %d is not an owner table", table)
		}
		rules, err := claimedLinux(c)
		if err != nil {
			return nil, err
		}
		r, err := rules.OpenTableRouter(name, table)
		if err != nil {
			return nil, err
		}
		return r, nil
	}, nil
}

func supported() (bool, string) { return true, "" }

func privileged() (tunx.Lack, string) {
	if !CanManageLinks() {
		return tunx.LackDenied, "no CAP_NET_ADMIN: run as root or grant it (setcap cap_net_admin+ep, container --cap-add NET_ADMIN)"
	}
	return tunx.LackNone, ""
}

func guard(c tunx.RouteConfig) (tunx.GuardFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	return func(block bool) (tunx.Guard, error) {
		rules, err := claimedLinux(c)
		if err != nil {
			return nil, err
		}
		g, err := rules.OpenGuard(block)
		if err != nil {
			return nil, err
		}
		return g, nil
	}, nil
}

func claim(c tunx.RouteConfig, keep bool) (func(), Swept, error) {
	if err := c.Validate(); err != nil {
		return nil, Swept{}, err
	}
	id, err := policyID(c.PriorityBase)
	if err != nil {
		return nil, Swept{}, err
	}
	release, err := rtnl.Claim(c)
	if err != nil {
		return nil, Swept{}, err
	}
	swept, held, err := sweep(c, keep)
	if err != nil {
		release()
		return nil, swept, err
	}
	c.TransportPeers = slices.Clone(c.TransportPeers)
	policy := rtnl.NewRules(c)
	if held {
		if err = policy.Hold(); err != nil {
			release()
			return nil, swept, err
		}
	}
	linuxClaims.Lock()
	linuxClaims.policies[id] = linuxPolicy{cfg: c, rules: policy}
	linuxClaims.Unlock()
	return sync.OnceFunc(func() {
		linuxClaims.Lock()
		defer linuxClaims.Unlock()
		delete(linuxClaims.policies, id)
		policy.Leave()
		release()
	}), swept, nil
}

// sweep reports whether it kept a block that is in force.
func sweep(c tunx.RouteConfig, keep bool) (Swept, bool, error) {
	held := false
	if keep {
		var err error
		if held, err = rtnl.Blocks(c); err != nil {
			return Swept{}, false, err
		}
	}
	remove := rtnl.Sweep
	if held {
		remove = rtnl.SweepKeepingBlock
	}
	rules, routes, err := remove(c)
	return Swept{Rules: rules, Routes: routes}, held, err
}

func recoverWithin(c tunx.RouteConfig, tables tunx.TableRange) (Swept, error) {
	if err := c.Validate(); err != nil {
		return Swept{}, err
	}
	release, err := rtnl.Claim(c)
	if err != nil {
		return Swept{}, err
	}
	defer release()
	rules, routes, err := rtnl.SweepWithin(c, tables.Contains)
	return Swept{Rules: rules, Routes: routes}, err
}

func bindSocket(c tunx.RouteConfig, _ string, _ int, conn syscall.RawConn) error {
	return socketOption(conn, func(fd uintptr) error {
		mark, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if err != nil {
			return err
		}
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(uint32(mark)&^c.Mark.Mask|c.Mark.Value))
	})
}

func updatePolicy(c tunx.RouteConfig, next tunx.RoutePolicy) error {
	rules, err := claimedLinux(c)
	if err != nil {
		return err
	}
	return rules.UpdatePolicy(next)
}
func transportInterface(tunx.RouteConfig, netip.Addr) (int, error) { return 0, nil }

func transportPaths(tunx.RouteConfig) (func(netip.Addr) (int, error), error) {
	return func(netip.Addr) (int, error) { return 0, nil }, nil
}

func blockKept(c tunx.RouteConfig) (bool, error) {
	if err := c.Validate(); err != nil {
		return false, err
	}
	release, err := rtnl.Claim(c)
	if err != nil {
		return false, err
	}
	defer release()
	return rtnl.Blocks(c)
}

func recoverFailOpen(c tunx.RouteConfig) (Swept, error) {
	if err := c.Validate(); err != nil {
		return Swept{}, err
	}
	release, err := rtnl.Claim(c)
	if err != nil {
		return Swept{}, err
	}
	defer release()
	swept, _, err := sweep(c, true)
	return swept, err
}
