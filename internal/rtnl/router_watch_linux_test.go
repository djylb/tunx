//go:build linux

package rtnl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// TestRouterWatchInNetns: a route and a rule of the router removed
// from outside are installed again by Watch on the rtnetlink events
// alone (no Routes call, no network change), reported once settled; a
// removal in another table is not its concern (no check); Close ends Watch.
func TestRouterWatchInNetns(t *testing.T) {
	withRouterInterface(t, "t-rw1", func(ifi *net.Interface) error {
		const table, mark, mask = 102, 0x77, 0xff
		r, err := OpenRouter("t-rw1", testConfig(table, table+1, mark, mask), NewRules())
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		via := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.21.0.0/16")}
		if _, err := r.Set(1, via, nil, netip.Addr{}, netip.Addr{}); err != nil {
			return err
		}
		reports := make(chan tunx.RouteCheck, 8)
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			r.Watch(context.Background(), func(c tunx.RouteCheck, err error) {
				if err == nil {
					reports <- c
				}
			})
		}()
		next := func() (tunx.RouteCheck, error) {
			select {
			case c := <-reports:
				return c, nil
			case <-time.After(5 * time.Second):
				return tunx.RouteCheck{}, errors.New("no check reported")
			}
		}
		// A route of another table: not the router's concern (a check on
		// it would be the first report, with nothing restored).
		other := netip.MustParsePrefix("10.40.0.0/16")
		o := &Router{fd: r.fd, index: ifi.Index, cfg: testConfig(103, 104, 1, 1)}
		if err := o.route(unix.RTM_NEWROUTE, other, netip.Addr{}, false); err != nil {
			return err
		}
		if err := o.route(unix.RTM_DELROUTE, other, netip.Addr{}, false); err != nil {
			return err
		}
		// Someone removes both routes and the intercept rule.
		if err := errors.Join(r.route(unix.RTM_DELROUTE, via[0], netip.Addr{}, false), r.route(unix.RTM_DELROUTE, via[1], netip.Addr{}, false),
			routerRules(r.cfg, unix.AF_INET)[1].request(r.fd, unix.RTM_DELRULE)); err != nil {
			return err
		}
		ck, err := next()
		if err != nil {
			return err
		}
		if !slices.Equal(ck.Restored, via) || !ck.Rules {
			return fmt.Errorf("watch check: %+v", ck)
		}
		if src, err := source("10.20.1.1", 0); err != nil || src != netip.MustParseAddr("10.9.0.1") {
			return fmt.Errorf("not routed again: %v %w", src, nonNil(err))
		}
		_ = r.Close()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			return errors.New("Watch did not end with Close")
		}
		return nil
	})
}
