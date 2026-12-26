//go:build linux

package rtnl

import (
	"context"
	"errors"
	"fmt"
	"github.com/djylb/tunx"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx/internal/testkit"
)

// nonNil is err, or a placeholder when the check failed without an error:
// a diagnostic can then wrap it with %w whether or not there is one.
func nonNil(err error) error {
	if err == nil {
		return errors.New("<nil>")
	}
	return err
}

// srcOf is the source address a UDP socket gets towards dst:port.
func srcOf(dst string, port int) netip.Addr {
	c, err := net.Dial("udp", net.JoinHostPort(dst, strconv.Itoa(port)))
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = c.Close() }()
	return netip.MustParseAddrPort(c.LocalAddr().String()).Addr()
}

// routable reports whether a UDP socket (marked mark when not 0) gets a
// route to dst:port (no packet is sent), and the dial's error when not.
func routable(dst string, port, mark int) (bool, error) {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) {
			if mark != 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			}
		})
		return serr
	}}
	c, err := d.DialContext(context.Background(), "udp", net.JoinHostPort(dst, strconv.Itoa(port)))
	if err != nil {
		return false, err
	}
	_ = c.Close()
	return true, nil
}

// TestGuardInNetns: the exit guard's kill switch makes unmarked traffic
// past the intercept table unreachable (both families) while marked
// sockets and the local network keep their routes; DNS to a resolver on
// the local network is refused too; without block nothing but the DNS
// rules is added; Close restores everything.
func TestGuardInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		f, ifi, err := newTAP("t-gd0")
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
		if _, err := c.Set(1, []netip.Prefix{netip.MustParsePrefix("10.1.0.2/24"), netip.MustParsePrefix("fd01::2/64")},
			tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})); err != nil {
			return err
		}
		const mark, table, block = 0x6e7063, 0x6e7063, 0x6e7064
		type probe struct {
			dst        string
			port, mark int
			want       bool
		}
		check := func(stage string, ps []probe) error {
			for _, p := range ps {
				if got, err := routable(p.dst, p.port, p.mark); got != p.want {
					return fmt.Errorf("%s: %s:%d mark %x routable %v (%w), want %v; %s", stage, p.dst, p.port, p.mark, got, nonNil(err), p.want, netState())
				}
			}
			return nil
		}
		open := []probe{{"203.0.113.8", 9, 0, true}, {"2001:db8::1", 9, 0, true}, {"10.1.0.1", 53, 0, true}, {"10.1.0.5", 9, 0, true}}
		if err := check("before", open); err != nil {
			return err
		}
		shared := NewRules(testConfig(table, block, mark, 0xffffffff))
		g, err := shared.OpenGuard(true)
		if err != nil {
			return err
		}
		// The exit is up: its device holds the intercept table's default
		// routes; DNS to the local resolver goes there too, the rest of
		// the local network stays direct.
		xf, xi, err := newTAP("t-gd1")
		if err != nil {
			_ = g.Close()
			return err
		}
		defer func() { _ = xf.Close() }()
		xc := IfConfig{Index: xi.Index}
		if err := errors.Join(LinkUp(xi.Index), xc.Bind()); err != nil {
			_ = g.Close()
			return err
		}
		defer xc.Close()
		if _, err := xc.Set(2, []netip.Prefix{netip.MustParsePrefix("10.2.0.2/24")}, nil); err != nil {
			_ = g.Close()
			return err
		}
		r, err := shared.OpenRouter("t-gd1")
		if err != nil {
			_ = g.Close()
			return err
		}
		if _, err := r.Set(3, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			_ = r.Close()
			_ = g.Close()
			return err
		}
		exit := netip.MustParseAddr("10.2.0.2")
		for _, p := range []struct {
			dst  string
			port int
			want netip.Addr
		}{{"203.0.113.8", 9, exit}, {"10.1.0.1", 53, exit}, {"10.1.0.5", 9, netip.MustParseAddr("10.1.0.2")}} {
			if got := srcOf(p.dst, p.port); got != p.want {
				_ = r.Close()
				_ = g.Close()
				return fmt.Errorf("exit up: %s:%d from %v, want %v", p.dst, p.port, got, p.want)
			}
		}
		// Stop between guard and router changes with the old shortcut
		// still present. Probe real kernel lookups before resuming.
		if err := checkInterruptedUpdate(shared, r, open[3].dst, mark, exit); err != nil {
			_ = r.Close()
			_ = g.Close()
			return err
		}
		// The exit is lost (its routing closes with the device).
		_ = r.Close()
		if err := check("kill switch", []probe{
			{"203.0.113.8", 9, 0, false}, {"2001:db8::1", 9, 0, false}, // no exit: never the host's default routes
			{"203.0.113.8", 9, mark, true}, {"2001:db8::1", 9, mark, true}, // marked sockets
			{"10.1.0.5", 9, 0, true},   // the local network
			{"10.1.0.1", 53, 0, false}, // DNS to the local resolver
			{"10.1.0.1", 53, mark, true},
		}); err != nil {
			_ = g.Close()
			return err
		}
		_ = g.Close()
		if err := check("after close", open); err != nil {
			return err
		}
		g, err = shared.OpenGuard(false)
		if err != nil {
			return err
		}
		// Without the kill switch: the intercept table is empty here, so DNS
		// falls through to the host's routes; nothing is blocked.
		err = check("no kill switch", open)
		_ = g.Close()
		if err != nil {
			return err
		}
		return errors.Join(check("closed again", open))
	})
}

// netState is the namespace's addresses, routes and rules, for a failure
// message.
func netState() string {
	var b strings.Builder
	for _, args := range [][]string{{"-d", "addr"}, {"-6", "route", "show", "table", "all"}, {"-4", "route", "show", "table", "all"}, {"-6", "rule"}} {
		out, err := exec.Command("ip", args...).CombinedOutput()
		fmt.Fprintf(&b, "\n$ ip %s (%v)\n%s", strings.Join(args, " "), err, out)
	}
	return b.String()
}

func checkInterruptedUpdate(rs *Rules, r *Router, dst string, mark int, exit netip.Addr) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	if err = LinkUp(lo.Index); err != nil {
		return err
	}
	fault := errors.New("cannot remove suppress rule")
	request := rs.ops.request
	rs.ops.request = func(k ruleKey, fd int, typ uint16) error {
		if k.prio == rs.cfg.PriorityBase+prioSuppress && typ == unix.RTM_DELRULE {
			return fault
		}
		return request(k, fd, typ)
	}
	next := tunx.RoutePolicy{TunnelLocal: true}
	err = r.UpdatePolicy(next)
	rs.ops.request = request
	if !errors.Is(err, fault) {
		return fmt.Errorf("unexpected update result: %w", nonNil(err))
	}
	if ok, e := routable(dst, 9, 0); ok || !errors.Is(e, unix.ENETUNREACH) {
		return fmt.Errorf("local path escaped the guard: %w", nonNil(e))
	}
	if ok, e := routable(dst, 9, mark); !ok {
		return fmt.Errorf("marked socket blocked: %w", e)
	}
	if ok, e := routable(netip.IPv6Loopback().String(), 9, 0); !ok {
		return fmt.Errorf("loopback blocked: %w", e)
	}
	if err = rs.UpdatePolicy(next); err != nil {
		return err
	}
	if got := srcOf(dst, 9); got != exit {
		return errors.New("local path did not enter tunnel")
	}
	return r.UpdatePolicy(tunx.RoutePolicy{})
}
