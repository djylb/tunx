//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/tundrv"
)

func ciPolicy() tunx.RouteConfig {
	return tunx.RouteConfig{
		Table: 197, BlockTable: 198, PriorityBase: 21700, Mark: tunx.Mark{Value: 1, Mask: 1},
		TransportPeers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("[2001:db8::9]:443")},
	}
}

var ciVia = []netip.Prefix{netip.MustParsePrefix("198.18.90.0/26"), netip.MustParsePrefix("2001:db8:90::/120")}

func openCIPolicy(t *testing.T, name string) (func(), tunx.Router, tunx.Guard) {
	t.Helper()
	cfg := ciPolicy()
	release, _, err := Claim(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	factory, err := Router(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := factory(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	gf, err := Guard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gf(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	a, err := r.Set(1, ciVia, nil, netip.Addr{}, netip.Addr{})
	if err != nil || a != (tunx.Applied{V4: 1, V6: 1}) {
		t.Fatal(a, err)
	}
	return release, r, g
}

func TestNativePolicyLifecycle(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	if ok, why := Supported(); !ok || CanManageLinks() {
		t.Fatal(ok, why)
	}
	cfg := ciPolicy()
	if name := os.Getenv("TUNX_CRASH_INTERFACE"); name != "" {
		_, _, _ = openCIPolicy(t, name)
		os.Exit(37) // Deliberately skip Close and every test cleanup.
	}
	dev, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{Name: "tunx-ci%d", MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Error(err)
		}
	})
	wait := addressNotifications(t)
	for {
		a, e := dev.(tunx.Configurable).Configure(1, []netip.Prefix{netip.MustParsePrefix("198.18.91.1/24"), netip.MustParsePrefix("2001:db8:91::1/64")}, nil)
		if e == nil {
			break
		}
		if wait == nil || a != (tunx.Applied{V4: 1}) {
			t.Fatal(e)
		}
		wait()
	}
	name := dev.(interface{ Name() string }).Name()
	link, err := interfaceID(name)
	if err != nil {
		t.Fatal(err)
	}
	settings := checkHostSettings(t, link)
	release, r, g := openCIPolicy(t, name)
	settings(true)
	if _, err = Recover(cfg); err == nil {
		t.Fatal("recovered a live claim")
	}
	verifyGuard(t, g, false)
	if err = g.SetBlock(true); err != nil {
		t.Fatal(err)
	}
	verifyGuard(t, g, true)
	if err = g.SetBlock(false); err != nil {
		t.Fatal(err)
	}
	row := nativeRoute{Dst: ciVia[0], Link: link}
	if err = changeRoute(row, false, cfg.Table); err != nil {
		t.Fatal(err)
	}
	check, err := r.Routes()
	if err != nil || !slices.Contains(check.Restored, row.Dst) {
		t.Fatal(check, err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	checkGone := guardRemoval(t, g)
	if err = g.Close(); err != nil {
		t.Fatal(err)
	}
	checkGone()
	settings(false)
	release()

	foreign := nativeRoute{Dst: netip.MustParsePrefix("198.18.92.0/26"), Link: link}
	if err = changeRoute(foreign, true, cfg.Table+1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := changeRoute(foreign, false, cfg.Table+1); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativePolicyLifecycle$", "-test.timeout=25s")
	cmd.Env = append(os.Environ(), "TUNX_CRASH_INTERFACE="+name)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 37 {
		t.Fatalf("child: %v\n%s", err, output)
	}
	// Replace one journaled row with a foreign row of exactly the same
	// destination, interface and gateway before recovery.
	replaced := nativeRoute{Link: link, Dst: ciVia[0]}
	if err = changeRoute(replaced, false, cfg.Table); err != nil {
		t.Fatal(err)
	}
	if err = changeRoute(replaced, true, cfg.Table+1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := changeRoute(replaced, false, cfg.Table+1); e != nil {
			t.Error(e)
		}
	})
	swept, err := Recover(cfg)
	if err != nil || swept.Routes < len(ciVia)-1 {
		t.Fatal(swept, err)
	}
	swept, err = Recover(cfg)
	if err != nil || swept != (Swept{}) {
		t.Fatal(swept, err)
	}
	for _, dst := range ciVia {
		table, e := readTable(dst.Addr().Is4(), cfg.Table)
		if e != nil {
			t.Fatal(e)
		}
		row := nativeRoute{Link: link, Dst: dst}
		observed, present := table[row]
		if present != (row == replaced) || observed.marked {
			t.Fatalf("unexpected recovered row %s: %+v present=%t", dst, observed, present)
		}
		if dst.Addr().Is4() {
			if _, ok := table[foreign]; !ok {
				t.Fatal("foreign route was removed")
			}
		}
	}
	settings(false)
	if _, err = r.Routes(); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

// The socket is never connected. Read back the actual kernel option without
// creating a device, changing host routes or transmitting a packet.
func TestBindSocketReadback(t *testing.T) {
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if link.Flags&net.FlagLoopback == 0 {
			continue
		}
		for _, network := range []string{"udp4", "udp6"} {
			var lc net.ListenConfig
			lc.Control = func(network, _ string, raw syscall.RawConn) error {
				if e := BindSocket(ciPolicy(), network, link.Index, raw); e != nil {
					return e
				}
				return socketOption(raw, func(fd uintptr) error {
					got, e := boundIndex(fd, network == "udp4")
					if e == nil && got != link.Index {
						return fmt.Errorf("bound index %d, want %d", got, link.Index)
					}
					return e
				})
			}
			addr := "127.0.0.1:0"
			if network == "udp6" {
				addr = "[::1]:0"
			}
			sock, e := lc.ListenPacket(t.Context(), network, addr)
			if e != nil {
				t.Fatal(e)
			}
			if e = sock.Close(); e != nil {
				t.Fatal(e)
			}
		}
		return
	}
	t.Fatal("loopback interface missing")
}
