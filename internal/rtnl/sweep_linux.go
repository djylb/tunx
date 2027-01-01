//go:build linux

package rtnl

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/routepolicy"
)

// Claim reserves the configured priority band in the calling namespace.
func Claim(c tunx.RouteConfig) (release func(), err error) {
	name := fmt.Sprintf("tunx-policy-%d", c.PriorityBase)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: "@" + name}); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			return nil, fmt.Errorf("tunx: routing policy %s is held by another running instance: %w", name, fs.ErrExist)
		}
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { _ = unix.Close(fd) }) }, nil
}

// Sweep removes what an earlier run left: every rule of both
// families matching the configured rules, and every route in its tables.
// Only the holder of the Claim calls it, before installing anything; it
// returns the counts removed.
func Sweep(c tunx.RouteConfig) (rules, routes int, err error) {
	return SweepWithin(c, func(uint32) bool { return true })
}

// SweepWithin is Sweep for a policy of which others use some tables. It
// leaves the routes of the tables that free rejects.
func SweepWithin(c tunx.RouteConfig, free func(table uint32) bool) (rules, routes int, err error) {
	return sweep(c, free, nil)
}

// SweepKeepingBlock is Sweep except for the rules and routes of a guard that
// blocks, with its capture of DNS.
func SweepKeepingBlock(c tunx.RouteConfig) (rules, routes int, err error) {
	return sweep(c, func(table uint32) bool { return table != c.BlockTable }, slices.Concat(dnsRules(c), blockRules(c)))
}

// Blocks reports whether an earlier run left a block in force.
func Blocks(c tunx.RouteConfig) (bool, error) {
	fd, err := socket()
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		present, err := policyRules(fd, fam)
		if err != nil {
			return false, err
		}
		if present[blockRule(c, fam)] {
			return true, nil
		}
	}
	return false, nil
}

func sweep(c tunx.RouteConfig, free func(table uint32) bool, keep []ruleKey) (rules, routes int, err error) {
	fd, err := socket()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	// The last live policy may differ from the startup configuration.
	c.TunnelLocal = false
	var errs []error
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		expected := map[uint32]ruleKey{c.PriorityBase + prioTransition: transitionRule(c, fam)}
		for _, group := range [][]ruleKey{routerRules(c, fam), dnsRules(c), blockRules(c)} {
			for _, r := range group {
				if r.fam == fam {
					expected[r.prio] = r
				}
			}
		}
		ownerRules := tableRules(c, fam, prioOwner)
		owner := ownerRules[len(ownerRules)-1]
		want := func(r ruleKey) (ruleKey, bool) {
			if slices.Contains(keep, r) {
				return ruleKey{}, false
			}
			if r.prio == owner.prio && c.OwnerTables.Contains(r.table) {
				k := owner
				k.table = r.table
				return k, true
			}
			return byPrio(expected)(r)
		}
		n, deleteErr := removeRules(fd, fam, want)
		rules += n
		errs = append(errs, deleteErr)
		es, derr := dump(fd, unix.RTM_GETROUTE, unix.RTM_NEWROUTE, fam)
		if derr != nil {
			return rules, routes, derr
		}
		for _, b := range es {
			e, ok := parseRoute(b)
			if !ok {
				return rules, routes, errors.Join(errors.Join(errs...), unix.EBADMSG)
			}
			if (e.table != c.Table && e.table != c.BlockTable && !c.OwnerTables.Contains(e.table)) || !free(e.table) {
				continue
			}
			if err := requestOn(fd, unix.RTM_DELROUTE, unix.NLM_F_ACK, b, nil); err != nil {
				if errors.Is(err, unix.ESRCH) {
					continue
				}
				errs = append(errs, fmt.Errorf("tunx: route %s table %d: %w", e.dst, e.table, err))
				continue
			}
			routes++
		}
	}
	return rules, routes, errors.Join(errs...)
}

// byPrio expects the rule of each priority in m.
func byPrio(m map[uint32]ruleKey) func(ruleKey) (ruleKey, bool) {
	return func(r ruleKey) (ruleKey, bool) {
		k, ok := m[r.prio]
		return k, ok
	}
}

// Linux rule_find treats a zero mark, absent mask and absent selectors as
// wildcards, even for a DELRULE made from a dump. Check dump order before
// deleting: an earlier, more specific rule can otherwise be removed instead.
func removeRules(fd int, fam uint8, expected func(ruleKey) (ruleKey, bool)) (int, error) {
	entries, err := dump(fd, unix.RTM_GETRULE, unix.RTM_NEWRULE, fam)
	if err != nil {
		return 0, err
	}
	blocked := make(map[uint32]bool)
	var count int
	var errs []error
	for _, b := range entries {
		r, exact := parseRule(b)
		k, ok := expected(r)
		if !ok || r.table != k.table {
			continue
		}
		if !exact || r != k {
			if (k.mark == 0 || r.mark == k.mark) && (k.mask == 0 || r.mask == k.mask) && (!k.suppress || r.suppress) && (k.proto == 0 || r.proto == k.proto) {
				blocked[k.prio] = true
			}
			continue
		}
		if blocked[k.prio] {
			errs = append(errs, fmt.Errorf("tunx: cannot delete rule %d without matching an earlier foreign rule", k.prio))
			continue
		}
		err = requestOn(fd, unix.RTM_DELRULE, unix.NLM_F_ACK, b, nil)
		switch {
		case err == nil:
			count++
		case !errors.Is(err, unix.ENOENT):
			errs = append(errs, fmt.Errorf("tunx: remove rule %d: %w", r.prio, err))
		}
	}
	return count, errors.Join(errs...)
}

// dump saves the raw messages for the deletes issued after the dump ends.
func dump(fd int, get, want uint16, fam uint8) ([][]byte, error) {
	var out [][]byte
	if err := walkDump(fd, get, want, fam, 3, func(b []byte) {
		out = append(out, slices.Clone(b))
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// Rules counts the users of each rule of the routing policy within the
// process: the Routers of several devices share the intercept policy's
// two rules per family (only the selected end routes, but a switch of the
// selected end runs both Routers at once). A rule is added by its first
// user and removed by its last, so one Router's removal never takes
// another's rule away. One Rules serves all Routers of a table.
type Rules struct {
	mu      sync.Mutex
	routers map[*Router]bool
	cfg     tunx.RouteConfig
	live    routepolicy.State
	guard   *Guard
	hosts   policyState
	ops     ruleOps
	n       map[ruleKey]int
}

// NewRules shares the live policy across the claim's routers and guard.
func NewRules(c tunx.RouteConfig) *Rules {
	return &Rules{cfg: c, live: routepolicy.State{RoutePolicy: c.RoutePolicy},
		ops: ruleOps{read: policyRules, request: ruleKey.request, routes: (*Router).routeOps},
		n:   map[ruleKey]int{}, routers: make(map[*Router]bool), hosts: policyState{owned: make(map[policyRoute]bool)}}
}

type ruleOps struct {
	routes  func(*Router, uint8) policyOps
	read    func(int, uint8) (map[ruleKey]bool, error)
	request func(ruleKey, int, uint16) error
}

type ruleKey struct {
	prio, table, mark, mask uint32
	fam, proto              uint8
	invert                  bool
	suppress, unreachable   bool
}

// acquire adds rule k for one more user (the kernel's copy on the
// first); a present rule on the first add is taken (the Claim holder
// swept the band: it can only be this process's).
func (rs *Rules) acquire(fd int, k ruleKey) error {
	if rs.n[k] == 0 {
		if err := rs.ops.request(k, fd, unix.RTM_NEWRULE); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	rs.n[k]++
	return nil
}

// release drops one user of rule k, removing it with the last.
func (rs *Rules) release(fd int, k ruleKey) error {
	switch rs.n[k] {
	case 0:
		return nil
	case 1:
		if err := rs.setRule(fd, k, false); err != nil {
			return err
		}
		delete(rs.n, k)
	default:
		rs.n[k]--
	}
	return nil
}

// parseRule accepts only selectors emitted by ruleKey.request. Kernel dump
// defaults are normalized, and unknown selectors leave the rule untouched.
func parseRule(b []byte) (ruleKey, bool) {
	if len(b) < sizeofRuleHdr || b[7] != unix.FR_ACT_TO_TBL && b[7] != unix.FR_ACT_UNREACHABLE {
		return ruleKey{}, false
	}
	flags := ne.Uint32(b[8:])
	exact := b[1] == 0 && b[2] == 0 && b[3] == 0 && flags&^uint32(fibRuleInvert) == 0
	r := ruleKey{fam: b[0], unreachable: b[7] == unix.FR_ACT_UNREACHABLE, table: uint32(b[4]), invert: flags&fibRuleInvert != 0}
	var priority, dport, portMask, static bool
	for a := b[sizeofRuleHdr:]; len(a) > 0; {
		if len(a) < 4 {
			return r, false
		}
		l := int(ne.Uint16(a))
		if l < 4 || l > len(a) {
			return r, false
		}
		typ := ne.Uint16(a[2:])
		v := a[4:l]
		a = a[min((l+3)&^3, len(a)):]
		switch typ {
		case unix.FRA_PRIORITY, unix.FRA_TABLE, unix.FRA_FWMARK, unix.FRA_FWMASK, unix.FRA_SUPPRESS_PREFIXLEN:
			if len(v) != 4 {
				return r, false
			}
			val := ne.Uint32(v)
			switch typ {
			case unix.FRA_PRIORITY:
				r.prio = val
				priority = true
			case unix.FRA_TABLE:
				r.table = val
			case unix.FRA_FWMARK:
				r.mark = val
			case unix.FRA_FWMASK:
				r.mask = val
			case unix.FRA_SUPPRESS_PREFIXLEN:
				if val != 0 && val != math.MaxUint32 {
					exact = false
				}
				r.suppress = val == 0
			}
		case unix.FRA_PROTOCOL:
			static = len(v) == 1 && v[0] == unix.RTPROT_STATIC
		case unix.FRA_IP_PROTO:
			if len(v) != 1 {
				return r, false
			}
			r.proto = v[0]
		case unix.FRA_DPORT_RANGE:
			dport = true
			if len(v) != 4 || ne.Uint16(v) != dnsPort || ne.Uint16(v[2:]) != dnsPort {
				exact = false
			}
		case fraDportMask:
			portMask = true
			if len(v) != 2 || ne.Uint16(v) != math.MaxUint16 {
				exact = false
			}
		default:
			exact = false
		}
	}
	if !static || !priority {
		return ruleKey{}, false
	}
	return r, exact && (r.proto != 0) == dport && (!portMask || dport)
}

// FRA_DPORT_MASK accompanies exact port ranges on newer kernels.
const fraDportMask = 29
