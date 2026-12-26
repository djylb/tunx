package routedrv

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func TestPeerPathsInNetns(t *testing.T) {
	withPeerPaths(t, func(cfg tunx.RouteConfig, r tunx.Router) error {
		var err error
		old := cfg.TransportPeers[0]
		next := netip.MustParseAddrPort("192.0.2.10:5500")
		check := func(peer netip.AddrPort, physical bool) error {
			var dialer net.Dialer
			conn, e := dialer.DialContext(t.Context(), "udp4", peer.String())
			if e != nil {
				return e
			}
			defer func() { _ = conn.Close() }()
			src := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
			if (src == netip.MustParseAddr("192.0.2.1")) != physical {
				return fmt.Errorf("peer %s selected source %s", peer, src)
			}
			return nil
		}
		if err = errors.Join(check(old, true), check(next, false)); err != nil {
			return err
		}
		if err = r.UpdatePolicy(tunx.RoutePolicy{TunnelLocal: true, TransportPeers: []netip.AddrPort{next}}); err != nil {
			return err
		}
		if err = errors.Join(check(old, false), check(next, true)); err != nil {
			return err
		}
		// Verify the public hook for each socket kind and preserve unrelated marks.
		for _, network := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
			lc := net.ListenConfig{Control: func(actual, _ string, raw syscall.RawConn) error {
				if e := socketOption(raw, func(fd uintptr) error { return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x10) }); e != nil {
					return e
				}
				if e := BindSocket(cfg, actual, 0, raw); e != nil {
					return e
				}
				return socketOption(raw, func(fd uintptr) error {
					mark, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
					if e == nil && mark != 0x11 {
						return fmt.Errorf("socket mark %#x", mark)
					}
					return e
				})
			}}
			var sock io.Closer
			if strings.HasPrefix(network, "udp") {
				sock, err = lc.ListenPacket(t.Context(), network, ":0")
			} else {
				sock, err = lc.Listen(t.Context(), network, ":0")
			}
			if err != nil {
				return err
			}
			if err = sock.Close(); err != nil {
				return err
			}
		}
		return nil
	})
}

func withPeerPaths(t *testing.T, run func(tunx.RouteConfig, tunx.Router) error) {
	t.Helper()
	testkit.InNetns(t, func() error {
		cfg := tunx.RouteConfig{Table: 111, BlockTable: 112, PriorityBase: 18100, Mark: tunx.Mark{Value: 1, Mask: 7}, TunnelLocal: true, TransportPeers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:5500")}}
		release, _, err := Claim(cfg)
		if err != nil {
			return err
		}
		defer release()
		for name, prefix := range map[string]string{"peer-tunnel": "198.18.99.1/24", "peer-uplink": "192.0.2.1/24"} {
			closeLink, e := OpenDummy(name, netip.MustParsePrefix(prefix))
			if e != nil {
				return e
			}
			defer func() { _ = closeLink() }()
		}
		factory, err := Router(cfg)
		if err != nil {
			return err
		}
		r, err := factory("peer-tunnel")
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		_, err = r.Set(1, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil, netip.Addr{}, netip.Addr{})
		if err != nil {
			return err
		}
		return run(cfg, r)
	})
}

func TestLocalUpdateInNetns(t *testing.T) {
	withPeerPaths(t, func(cfg tunx.RouteConfig, r tunx.Router) error {
		guard, err := Guard(cfg)
		if err != nil {
			return err
		}
		g, err := guard(true)
		if err != nil {
			return err
		}
		defer func() { _ = g.Close() }()
		peer := cfg.TransportPeers[0]
		lan := netip.AddrPortFrom(peer.Addr().Next(), peer.Port())
		source := func(dst netip.AddrPort, marked bool) (netip.Addr, error) {
			var d net.Dialer
			if marked {
				d.Control = func(network, _ string, raw syscall.RawConn) error {
					return BindSocket(cfg, network, 0, raw)
				}
			}
			c, e := d.DialContext(t.Context(), "udp4", dst.String())
			if e != nil {
				return netip.Addr{}, e
			}
			defer func() { _ = c.Close() }()
			return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), nil
		}
		uplink, err := source(peer, true)
		if err != nil {
			return err
		}
		for _, local := range []bool{false, true, false} {
			next := cfg.RoutePolicy
			next.TunnelLocal = local
			if err = UpdatePolicy(cfg, next); err != nil {
				return err
			}
			if err = r.UpdatePolicy(next); err != nil {
				return err
			}
			if check, e := r.Routes(); e != nil {
				return e
			} else if check.Version != 1 || check.Rules {
				return fmt.Errorf("unstable router after update: %+v", check)
			}
			if got, e := source(lan, false); e != nil {
				return e
			} else if (got != uplink) != local {
				return fmt.Errorf("wrong LAN path with TunnelLocal=%v", local)
			}
			if got, e := source(peer, true); e != nil || got != uplink {
				return errors.New("marked peer lost the uplink")
			}
			// The host throw bypasses the router. Only the guard can
			// prevent an unmarked socket from taking this path.
			if got, e := source(peer, false); local && !errors.Is(e, unix.EHOSTUNREACH) && !errors.Is(e, unix.ENETUNREACH) || !local && (e != nil || got != uplink) {
				return errors.Join(fmt.Errorf("wrong guard with TunnelLocal=%v", local), e)
			}
		}
		return nil
	})
}
