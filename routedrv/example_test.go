package routedrv_test

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/routedrv"
)

func ExampleRouter() { //nolint:testableexamples // Running a policy requires a caller-owned tunnel and administrative privileges.
	configure := func(tunnel string, uplink int, peer netip.AddrPort, run func(*net.Dialer) error) (err error) {
		cfg := tunx.RouteConfig{Table: 100, BlockTable: 101, PriorityBase: 18000,
			Mark: tunx.Mark{Value: 1, Mask: 1}, TransportPeers: []netip.AddrPort{peer}}
		release, _, err := routedrv.Claim(cfg)
		if err != nil {
			return err
		}
		defer release()
		newGuard, err := routedrv.Guard(cfg)
		if err != nil {
			return err
		}
		guard, err := newGuard(true)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, guard.Close()) }()
		newRouter, err := routedrv.Router(cfg)
		if err != nil {
			return err
		}
		router, err := newRouter(tunnel)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, router.Close()) }()
		_, err = router.Set(1, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, nil, netip.Addr{}, netip.Addr{})
		if err != nil {
			return err
		}
		return run(&net.Dialer{Control: func(network, _ string, conn syscall.RawConn) error {
			return routedrv.BindSocket(cfg, network, uplink, conn)
		}})
	}
	_ = configure
}
