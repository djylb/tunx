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
		if err = r.SetTransportPeers([]netip.AddrPort{next}); err != nil {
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
