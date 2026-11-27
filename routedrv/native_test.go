//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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

func openCIPolicy(t *testing.T, name string, cfg tunx.RouteConfig) (func(), tunx.Router, tunx.Guard) {
	t.Helper()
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
		_, _, g := openCIPolicy(t, name, cfg)
		if err := g.SetBlock(true); err != nil {
			t.Fatal(err)
		}
		saveCrashGuard(t, g)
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
	reports := make(chan error, 4)
	cfg.Report = func(n int, err error) {
		if err == nil && n <= 0 {
			err = errors.New("empty repair report")
		}
		reports <- err
	}
	release, r, g := openCIPolicy(t, name, cfg)
	settings(true)
	if _, err = Recover(cfg); err == nil {
		t.Fatal("recovered a live claim")
	}
	changed := cfg
	changed.TunnelLocal = !changed.TunnelLocal
	if p, e := active(changed); e == nil || p != nil {
		t.Fatal("accepted mismatched active claim")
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
	t.Run("peer updates", func(t *testing.T) { testPeerUpdates(t, r, g) })
	if _, err = r.Routes(); err != nil {
		t.Fatal(err)
	}
	// A write failure occurs after the first kernel route was removed.
	// Close must reinstall it and retain the previous plan and version.
	nr := r.(*nativeRouter)
	nr.p.writeJournal = func([]byte) error { nr.p.writeJournal = nr.p.store.write; return io.ErrUnexpectedEOF }
	beforeClose, _ := readTable(true, cfg.Table)
	closeErr := r.Close()
	if !errors.Is(closeErr, io.ErrUnexpectedEOF) {
		t.Fatal(closeErr)
	}
	table, err := readTable(true, cfg.Table)
	if err != nil || !table[row].marked {
		for k, v := range table {
			if k.Dst.Overlaps(row.Dst) {
				t.Logf("after close row %+v %+v", k, v)
			}
		}
		for k, v := range beforeClose {
			if k.Dst.Overlaps(row.Dst) {
				t.Logf("before close row %+v %+v", k, v)
			}
		}
		t.Logf("journal routes %+v plan %+v", nr.p.log.Routes, nr.plan)
		t.Fatal("close rollback", table[row], err, closeErr)
	}
	contendCtx, cancelContend := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancelContend()
	contender := exec.CommandContext(contendCtx, os.Args[0], "-test.run=^TestNativeClaimConflict$", "-test.timeout=6s")
	contender.Env = append(os.Environ(), "TUNX_TEST_CLAIM_CONFLICT=1")
	if out, e := contender.CombinedOutput(); e != nil {
		t.Fatalf("contender: %v %s", e, out)
	}
	damageGuard(t, g)
	ended := make(chan struct{})
	ctxWatch, stopWatch := context.WithCancel(t.Context())
	defer stopWatch()
	go func() { defer close(ended); r.Watch(ctxWatch, func(tunx.RouteCheck, error) {}) }()
	select {
	case err = <-reports:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("watch did not report guard repair")
	}
	verifyGuard(t, g, false)
	checkGone := guardRemoval(t, g)
	nr.p.writeJournal = func(data []byte) error {
		if !nr.p.log.Anchor && len(nr.p.log.Routes)+len(nr.p.log.Metrics) > 0 {
			return errors.New("guard withdrawn before route cleanup")
		}
		return nr.p.store.write(data)
	}
	release()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch survived release")
	}
	select {
	case e := <-reports:
		t.Fatalf("unexpected release report: %v", e)
	default:
	}
	checkGone()
	table, err = readTable(true, cfg.Table)
	if err != nil || table[row].marked {
		t.Fatal("release left route", err)
	}
	settings(false)
	if err = g.SetBlock(true); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}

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
	witness := filepath.Join(t.TempDir(), "crashed-guard.json")
	cmd.Env = append(os.Environ(), "TUNX_CRASH_INTERFACE="+name, "TUNX_CRASH_WITNESS="+witness)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 37 {
		t.Fatalf("child: %v\n%s", err, output)
	}
	afterRecover := readCrashGuard(t, witness)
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
	if err != nil || swept.Rules == 0 || swept.Routes < len(ciVia)-1 {
		t.Fatal(swept, err)
	}
	afterRecover()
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
		for _, network := range []string{"udp4", "udp6", "tcp4", "tcp6"} {
			var lc net.ListenConfig
			lc.Control = func(network, _ string, raw syscall.RawConn) error {
				if e := BindSocket(ciPolicy(), network, 0, raw); e == nil || !strings.Contains(e.Error(), "uplink") {
					return fmt.Errorf("unexpected invalid uplink result: %w", e)
				}
				if e := BindSocket(ciPolicy(), network, link.Index, raw); e != nil {
					return e
				}
				return socketOption(raw, func(fd uintptr) error {
					got, e := boundIndex(fd, strings.HasSuffix(network, "4"))
					if e == nil && got != link.Index {
						return fmt.Errorf("bound index %d, want %d", got, link.Index)
					}
					return e
				})
			}
			addr := "127.0.0.1:0"
			if strings.HasSuffix(network, "6") {
				addr = "[::1]:0"
			}
			var sock io.Closer
			var e error
			if strings.HasPrefix(network, "udp") {
				sock, e = lc.ListenPacket(t.Context(), network, addr)
			} else {
				sock, e = lc.Listen(t.Context(), network, addr)
			}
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

func testPeerUpdates(t *testing.T, r tunx.Router, g tunx.Guard) {
	t.Helper()
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var lo uint64
	for _, l := range links {
		if l.Flags&net.FlagLoopback != 0 {
			lo, err = interfaceID(l.Name)
			break
		}
	}
	if err != nil || lo == 0 {
		t.Fatal("loopback", err)
	}
	cfg := ciPolicy()
	// Supply on-link physical paths for BOTH families even on an IPv4-only
	// runner. The synthetic prefixes never need to transmit a packet.
	paths := []nativeRoute{{Link: lo, Dst: netip.MustParsePrefix("198.18.90.16/28")}, {Link: lo, Dst: netip.MustParsePrefix("2001:db8:90::20/124")}}
	for _, path := range paths {
		if err = changeRoute(path, true, cfg.Table+1); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if e := changeRoute(path, false, cfg.Table+1); e != nil {
				t.Error(e)
			}
		})
	}
	var peers []netip.AddrPort
	for _, path := range paths {
		peers = append(peers, netip.AddrPortFrom(path.Dst.Addr().Next(), 443))
	}
	nr := r.(*nativeRouter)
	nr.p.writeJournal = func([]byte) error { nr.p.writeJournal = nr.p.store.write; return io.ErrUnexpectedEOF }
	if e := r.SetTransportPeers(peers); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("peer rollback", e)
	}
	verifyPeers(t, g, cfg.TransportPeers)
	for _, peer := range peers {
		a := peer.Addr()
		table, e := readTable(a.Is4(), cfg.Table)
		if e != nil || table[nativeRoute{Link: lo, Dst: netip.PrefixFrom(a, a.BitLen())}].marked {
			t.Fatal("partial peer update", peer, e)
		}
	}
	for _, on := range []bool{true, false} {
		next := cfg.TransportPeers
		if on {
			next = peers
		}
		if err = r.SetTransportPeers(next); err != nil {
			t.Fatal(err)
		}
		intact, e := g.(*nativeGuard).firewall.intact(r.(*nativeRouter).p)
		if e != nil || !intact {
			t.Fatal("peer guard readback", intact, e)
		}
		verifyPeers(t, g, next)
		for _, peer := range peers {
			a := peer.Addr()
			rows, e := readTable(a.Is4(), cfg.Table)
			if e != nil || rows[nativeRoute{Dst: netip.PrefixFrom(a, a.BitLen()), Link: lo}].marked != on {
				t.Fatal(peer, on, e)
			}
		}
	}
}

func TestNativeClaimConflict(t *testing.T) {
	if os.Getenv("TUNX_TEST_CLAIM_CONFLICT") != "1" {
		t.Skip("runs in the claim contender subprocess")
	}
	release, _, err := Claim(ciPolicy())
	if release != nil {
		release()
	}
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("claim contention: %v", err)
	}
}

func TestOriginalPeerGateway(t *testing.T) {
	for _, tc := range []struct{ host, network, gw string }{
		{"192.0.2.8", "192.0.2.0/24", "10.0.0.1"},
		{"2001:db8::8", "2001:db8::/64", "fe80::1"},
	} {
		a := netip.MustParseAddr(tc.host)
		host := netip.PrefixFrom(a, a.BitLen())
		gateway := netip.MustParseAddr(tc.gw)
		path := nativeRoute{Dst: netip.MustParsePrefix(tc.network), Gateway: gateway, Link: 1}
		pinned := nativeRoute{Dst: host, Gateway: gateway.Next(), Link: 1}
		p := &policy{links: map[uint64]*nativeRouter{2: {}}, log: journal{Routes: []nativeRoute{pinned}}}
		got, err := p.originalPath(a, routeTable{path: {}, pinned: {marked: true}, {Dst: host, Link: 2}: {marked: true}})
		if err != nil || got != (nativeRoute{Dst: host, Link: 1, Gateway: gateway}) {
			t.Fatal(got, err)
		}
		if _, err = p.originalPath(a, routeTable{path: {unreachable: true}}); err == nil {
			t.Fatal("turned a rejected path into a host route")
		}
	}
}

// Use a second, unclaimed device as the physical uplink. Observe the actual
// outgoing UDP datagrams on its receive queue without using the runner's NIC.
func TestNativeEstablishedFlows(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{Name: "flow-ci%d", MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := dev.Close(); e != nil {
			t.Error(e)
		}
	})
	dst := netip.MustParseAddr("198.18.202.2")
	_, err = dev.(tunx.Configurable).Configure(1, []netip.Prefix{netip.MustParsePrefix("198.18.202.1/24")}, []netip.Prefix{netip.PrefixFrom(dst, 32)})
	if err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName(dev.(interface{ Name() string }).Name())
	if err != nil {
		t.Fatal(err)
	}
	cfg := ciPolicy()
	cfg.PriorityBase += tunx.RoutePriorityCount
	cfg.TransportPeers = []netip.AddrPort{netip.AddrPortFrom(dst, 40501)}
	release, _, err := Claim(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	factory, err := Guard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := factory(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := g.Close(); e != nil {
			t.Error(e)
		}
	})
	checkFlows := statefulUplink(t, link.Name, dst)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	received := make(chan string)
	go func() {
		var frame [2048]byte
		for {
			n, e := dev.Read(frame[:])
			if e != nil {
				return
			}
			if n < 28 || frame[0]>>4 != 4 || frame[9] != 17 || netip.AddrFrom4([4]byte(frame[16:20])) != dst {
				continue
			}
			start := int(frame[0]&15)*4 + 8
			if n < start {
				continue
			}
			select {
			case received <- string(frame[start:n]):
			case <-ctx.Done():
				return
			}
		}
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-received:
			if got != want {
				t.Fatalf("uplink delivered %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("waiting for %q on uplink: %v", want, ctx.Err())
		}
	}
	dialer := net.Dialer{Control: func(network, _ string, raw syscall.RawConn) error { return BindSocket(cfg, network, link.Index, raw) }}
	open := func(peer netip.AddrPort, label string) net.Conn {
		t.Helper()
		conn, e := dialer.DialContext(ctx, "udp4", peer.String())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, e = io.WriteString(conn, label); e != nil {
			t.Fatal(e)
		}
		expect(label)
		return conn
	}
	allow := open(cfg.TransportPeers[0], "allowed-before")
	denied := open(netip.AddrPortFrom(dst, 40502), "denied-before")
	checkFlows(false)
	if err = g.SetBlock(true); err != nil {
		t.Fatal(err)
	}
	checkFlows(true)
	// Some stacks report access denied at send, others drop the packet.
	// The permitted flow provides a positive delivery barrier on the uplink.
	_, _ = io.WriteString(denied, "unexpected-after")
	if _, err = io.WriteString(allow, "allowed-after"); err != nil {
		t.Fatal(err)
	}
	expect("allowed-after")
}
