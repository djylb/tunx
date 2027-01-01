//go:build darwin || (windows && (amd64 || arm64))

package routedrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/routepolicy"
	"github.com/djylb/tunx/tundrv"
)

func ciPolicy() tunx.RouteConfig {
	return tunx.RouteConfig{
		Table: 197, BlockTable: 198, PriorityBase: 21700, Mark: tunx.Mark{Value: 1, Mask: 1},
		TransportPeers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("[2001:db8::9]:443")},
	}
}

var ciVia = []netip.Prefix{netip.MustParsePrefix("198.18.90.0/26"), netip.MustParsePrefix("2001:db8:90::/120")}

// claimPolicy claims the route policy for cfg and releases it when t ends.
func claimPolicy(t *testing.T, cfg tunx.RouteConfig) func() {
	t.Helper()
	release, _, err := Claim(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return release
}

// openGuard opens the leak guard for cfg and closes it when t ends.
func openGuard(t *testing.T, cfg tunx.RouteConfig) tunx.Guard {
	t.Helper()
	factory, err := Guard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := factory(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	return g
}

func openCIPolicy(t *testing.T, name string, cfg tunx.RouteConfig) (func(), tunx.Router, tunx.Guard) {
	t.Helper()
	release := claimPolicy(t, cfg)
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
	g := openGuard(t, cfg)
	a, err := r.Set(1, ciVia, nil, netip.Addr{}, netip.Addr{})
	if err != nil || a != (tunx.Applied{V4: 1, V6: 1}) {
		t.Fatal(a, err)
	}
	return release, r, g
}

// openCIDevice opens a tunnel device with an address of each family, which
// macOS requires before it accepts routes over the interface.
func openCIDevice(t *testing.T) tunx.Device {
	t.Helper()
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
	return dev
}

func TestNativeDeviceOwnership(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev := openCIDevice(t)
	owner := dev.(tunx.RouteOwner)
	_, before := owner.OwnedRoutes() // the subnets of the addresses, where the system adds them
	cfg := ciPolicy()
	cfg.TransportPeers = nil
	release := claimPolicy(t, cfg)
	open, err := Router(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := open(dev.(interface{ Name() string }).Name())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Set(1, ciVia, nil, netip.Addr{}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(before, ciVia)
	slices.SortFunc(want, netip.Prefix.Compare)
	for range 2 {
		if _, err := r.Routes(); err != nil {
			t.Fatal(err)
		}
		_, got := owner.OwnedRoutes()
		slices.SortFunc(got, netip.Prefix.Compare)
		if !slices.Equal(got, want) {
			t.Fatalf("owned routes %v, want %v", got, want)
		}
	}
	release()
	if _, got := owner.OwnedRoutes(); !slices.Equal(got, before) {
		t.Fatalf("owned after release: %v, want %v", got, before)
	}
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
	dev := openCIDevice(t)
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
	closeErr := r.Close()
	if !errors.Is(closeErr, io.ErrUnexpectedEOF) {
		t.Fatal(closeErr)
	}
	table, err := readTable(true, cfg.Table)
	if err != nil || !table[row].marked {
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
	witness := filepath.Join(t.TempDir(), "crashed-guard.json")
	// The child leaves its block behind. Should this test end before its own
	// recovery, the host would stay without a network.
	t.Cleanup(func() {
		if _, e := Recover(cfg); e != nil {
			t.Error(e)
		}
	})
	crash := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativePolicyLifecycle$", "-test.timeout=25s")
		cmd.Env = append(os.Environ(), "TUNX_CRASH_INTERFACE="+name, "TUNX_CRASH_WITNESS="+witness)
		output, e := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() != 37 {
			t.Fatalf("child: %v\n%s", e, output)
		}
	}
	crash()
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
	removeForeign := sync.OnceValue(func() error { return changeRoute(replaced, false, cfg.Table+1) })
	t.Cleanup(func() {
		if e := removeForeign(); e != nil {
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
	if err = removeForeign(); err != nil {
		t.Fatal(err)
	}
	crash()
	if swept, err = RecoverFailOpen(cfg); err != nil || swept.Rules != 0 || swept.Routes == 0 {
		t.Fatal(swept, err)
	}
	afterRecover = readCrashGuard(t, witness) // it still blocks
	if kept, e := BlockKept(cfg); e != nil || !kept {
		t.Fatal(kept, e)
	}
	release, _, err = ClaimKeepingBlock(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	p, err := active(cfg)
	if err != nil {
		t.Fatal(err)
	}
	verifyGuard(t, p.guard, true)
	verifyGuard(t, openGuard(t, cfg), false)
	release()
	afterRecover()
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
	if e := r.UpdatePolicy(tunx.RoutePolicy{TransportPeers: peers}); !errors.Is(e, io.ErrUnexpectedEOF) {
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
		if err = r.UpdatePolicy(tunx.RoutePolicy{TransportPeers: next}); err != nil {
			t.Fatal(err)
		}
		intact, e := g.(*nativeGuard).p.firewall.intact(r.(*nativeRouter).p)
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

const privateGateway = "10.0.0.1"

func TestOriginalPeerGateway(t *testing.T) {
	for _, tc := range []struct{ host, network, gw string }{
		{"192.0.2.8", "192.0.2.0/24", privateGateway},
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
	_, err = dev.(tunx.Configurable).Configure(1, []netip.Prefix{netip.MustParsePrefix("198.18.202.1/24")}, []tunx.Route{{Dst: netip.PrefixFrom(dst, 32)}})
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
	claimPolicy(t, cfg)
	g := openGuard(t, cfg)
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

// TestJournalDecodesEarlierFieldOrder checks that a journal file written
// before the struct fields were reordered still decodes, because JSON object
// members are matched by name and not by position.
func TestJournalDecodesEarlierFieldOrder(t *testing.T) {
	const old = `{"table":197,"routes":[{"link":7,"dst":"198.18.90.0/26","gateway":"192.0.2.1","scoped":true}],` +
		`"metrics":[{"guid":"g","link":7,"v4":true,"metric":35,"automatic":1}],"firewall":{},"anchor":true}`
	var got journal
	if err := json.Unmarshal([]byte(old), &got); err != nil {
		t.Fatal(err)
	}
	want := journal{
		Table:   197,
		Routes:  []nativeRoute{{Link: 7, Dst: netip.MustParsePrefix("198.18.90.0/26"), Gateway: netip.MustParseAddr("192.0.2.1"), Scoped: true}},
		Metrics: []metricBackup{{GUID: "g", Link: 7, V4: true, Metric: 35, Automatic: 1}},
		Anchor:  true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded %+v, want %+v", got, want)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var again journal
	if err = json.Unmarshal(b, &again); err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("round trip %+v, %v", again, err)
	}
}

// Model the Darwin RIB, including the scoped copy of the uplink default.
func TestNativeWithdrawRemoteBeforeExit(t *testing.T) {
	gw := netip.MustParseAddr(privateGateway)
	lan := netip.PrefixFrom(gw, 24).Masked()
	remoteNet := netip.PrefixFrom(gw, 16).Masked()
	sibling := remoteNet.Addr().As4()
	sibling[1] ^= 1
	other := netip.PrefixFrom(netip.AddrFrom4(sibling), remoteNet.Bits())
	root := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	uplink := nativeRoute{Link: 1, Dst: root, Gateway: gw}
	physical := routeTable{uplink: {}, {Link: 1, Dst: lan}: {}, {Link: 1, Dst: other, Gateway: gw}: {}}
	p, table := fakeNativePolicy(t, physical)
	open := func(link uint64, name string, dst netip.Prefix) *nativeRouter {
		t.Helper()
		r := &nativeRouter{p: p, link: link, name: name, done: make(chan struct{})}
		p.links[link] = r
		if _, err := r.Set(1, []netip.Prefix{dst}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	check := func() {
		t.Helper()
		for row := range physical {
			if obs, ok := table[row]; !ok || obs.marked {
				t.Fatal("lost physical route", row)
			}
		}
		for row := range table {
			if !row.Scoped && row.Link != uplink.Link && (row.Dst.Overlaps(lan) || row.Dst.Overlaps(other)) {
				t.Fatal("shadowed physical network", row)
			}
		}
	}
	remote := open(2, "remote", remoteNet)
	exit := open(3, "exit", root)
	if !slices.ContainsFunc(p.log.Routes, func(row nativeRoute) bool { return row.Link == exit.link }) {
		t.Fatal("exit did not capture traffic")
	}
	check()
	scoped := uplink
	scoped.Scoped = true
	if !table[scoped].marked || !slices.ContainsFunc(p.log.Routes, func(row nativeRoute) bool { return row.Link == remote.link }) {
		t.Fatal("missing remote or scoped default")
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	check()
	if !table[scoped].marked || slices.ContainsFunc(p.log.Routes, func(row nativeRoute) bool { return row.Link == remote.link }) {
		t.Fatal("incorrect routes after remote withdrawal")
	}
	if err := exit.Close(); err != nil {
		t.Fatal(err)
	}
	check()
	if !maps.Equal(table, physical) || len(p.log.Routes) != 0 {
		t.Fatal("stale routes", table, p.log.Routes)
	}
}

func TestNativeRouteReadFailure(t *testing.T) {
	fault := errors.New("route snapshot unavailable")
	p := &policy{ops: nativeOps{
		read:   func(bool, uint32) (routeTable, error) { return nil, fault },
		change: func(nativeRoute, bool, uint32) error { t.Fatal("changed route after failed read"); return nil },
	}}
	dst := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	row := nativeRoute{Link: 1, Dst: dst}
	p.log.Routes = []nativeRoute{row}
	r := &nativeRouter{p: p, link: row.Link}
	if got, err := r.Set(1, []netip.Prefix{dst}, nil, netip.Addr{}, netip.Addr{}); !errors.Is(err, fault) || got != (tunx.Applied{}) {
		t.Fatal(got, err)
	}
	if removed, err := p.remove(row); !errors.Is(err, fault) || len(removed) != 0 || !slices.Contains(p.log.Routes, row) {
		t.Fatal(removed, err)
	}
}

func fakeNativePolicy(t *testing.T, physical routeTable) (*policy, routeTable) {
	t.Helper()
	table := maps.Clone(physical)
	p := &policy{links: make(map[uint64]*nativeRouter), writeJournal: func([]byte) error { return nil }}
	p.ops = nativeOps{
		scopedDefaults: true,
		read: func(v4 bool, _ uint32) (routeTable, error) {
			if !v4 {
				return routeTable{}, nil
			}
			return maps.Clone(table), nil
		},
		change: func(row nativeRoute, add bool, _ uint32) error {
			if _, foreign := physical[row]; foreign {
				t.Fatal("changed physical route", row)
			}
			if add {
				if _, exists := table[row]; exists {
					return fs.ErrExist
				}
				table[row] = observedRoute{marked: true}
			} else {
				delete(table, row)
			}
			return nil
		},
		linkID: func(name string) (uint64, error) {
			for id, r := range p.links {
				if r.name == name {
					return id, nil
				}
			}
			return 0, net.ErrClosed
		},
		metric: func(*policy, uint64, bool, bool) error { return nil },
	}
	return p, table
}

func TestNativeRouteReceipts(t *testing.T) {
	p, table := fakeNativePolicy(t, routeTable{})
	r := &nativeRouter{p: p, link: 2, name: "test", done: make(chan struct{})}
	p.links[r.link] = r
	var dev routepolicy.Device
	dev.Open(r.link)
	defer dev.Close()
	defer p.live.Attach(r.link, r.ownedRoutes)()
	a := nativeRoute{Link: r.link, Dst: ciVia[0]}
	b := nativeRoute{Link: r.link, Dst: netip.MustParsePrefix("192.0.2.0/24")}
	check := func(want ...netip.Prefix) {
		t.Helper()
		got := dev.Merge(nil)
		if !slices.Equal(got, want) {
			t.Fatalf("owned %v, want %v", got, want)
		}
	}
	fault := errors.New("injected")
	change := p.ops.change
	p.ops.change = func(row nativeRoute, add bool, marker uint32) error {
		if row == b && add || row == a && !add {
			return fault
		}
		return change(row, add, marker)
	}
	if _, err := r.Set(1, []netip.Prefix{a.Dst, b.Dst}, nil, netip.Addr{}, netip.Addr{}); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	// A failed add has a write-ahead record. A matching foreign row
	// arriving later must never turn that intent into a receipt.
	table[b] = observedRoute{marked: true}
	check(a.Dst)
	delete(table, b)
	if _, err := r.Set(2, nil, nil, netip.Addr{}, netip.Addr{}); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	check(a.Dst)
	read := p.ops.read
	p.ops.read = func(bool, uint32) (routeTable, error) { return nil, fault }
	check()
	p.ops.read = read
	check(a.Dst)
	table[a] = observedRoute{}
	check()
	table[a] = observedRoute{marked: true}
	check()
	delete(table, a)
	p.ops.change = change
	if _, err := r.Set(3, []netip.Prefix{a.Dst}, nil, netip.Addr{}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	check(a.Dst)
	if got := dev.Merge([]netip.Prefix{a.Dst, b.Dst}); len(got) != 2 || !slices.Contains(got, b.Dst) {
		t.Fatal(got)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			got := dev.Merge(nil)
			if len(got) != 0 {
				got[0] = b.Dst
			}
		}
	}()
	for range 10 {
		if _, err := r.Set(3, nil, nil, netip.Addr{}, netip.Addr{}); err != nil {
			t.Error(err)
		}
		if _, err := r.Set(3, []netip.Prefix{a.Dst}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			t.Error(err)
		}
	}
	<-done
	check(a.Dst)
	p.ops.linkID = func(string) (uint64, error) { return 3, nil }
	check()
	p.ops.linkID = func(string) (uint64, error) { return r.link, nil }
	check()
}

// A peer that no uplink reaches needs no exception, and must not keep the
// family of the reachable ones from being applied.
func TestNativePeerWithoutUplink(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	lan := nativeRoute{Link: 1, Dst: netip.MustParsePrefix("192.0.2.0/24"), Gateway: gw}
	near, far := netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("203.0.113.9:443")
	p, table := fakeNativePolicy(t, routeTable{lan: {}})
	p.live.TransportPeers = []netip.AddrPort{far, near}
	r := &nativeRouter{p: p, link: 2, name: "test", done: make(chan struct{})}
	p.links[r.link] = r
	everything := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	pinned := func(peer netip.AddrPort) bool {
		_, ok := table[nativeRoute{Link: 1, Dst: netip.PrefixFrom(peer.Addr(), 32), Gateway: gw}]
		return ok
	}
	apply := func(version uint64, wantFar bool) {
		t.Helper()
		got, err := r.Set(version, []netip.Prefix{everything}, nil, netip.Addr{}, netip.Addr{})
		if err != nil || got.V4 != version {
			t.Fatal(got, err)
		}
		if !pinned(near) || pinned(far) != wantFar {
			t.Fatal("exceptions", table)
		}
	}
	apply(1, false)
	// The exception follows the uplink.
	uplink := nativeRoute{Link: 1, Dst: everything, Gateway: gw}
	table[uplink] = observedRoute{}
	apply(2, true)
	table[uplink] = observedRoute{unreachable: true}
	apply(3, false)
	delete(table, uplink)
	apply(4, false)
}

func TestNativeDirectRouteScope(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	uplink := nativeRoute{Link: 1, Dst: netip.MustParsePrefix("0.0.0.0/0"), Gateway: gw}
	p, _ := fakeNativePolicy(t, routeTable{uplink: {}})
	a := &nativeRouter{p: p, link: 2, name: "first", done: make(chan struct{})}
	b := &nativeRouter{p: p, link: 3, name: "second", done: make(chan struct{})}
	p.links[a.link], p.links[b.link] = a, b
	if _, err := a.Set(1, ciVia[:1], nil, netip.Addr{}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Set(1, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, nil, gw, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if got := b.ownedRoutes(); len(got) != 0 {
		t.Fatal("gateway or other interface", got)
	}
	if got := a.ownedRoutes(); !slices.Equal(got, ciVia[:1]) {
		t.Fatal("direct route", got)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if got := a.ownedRoutes(); len(got) != 0 {
		t.Fatal("closed router", got)
	}
}

func TestNativeDeviceReuse(t *testing.T) {
	var old, next routepolicy.Device
	var first, second routepolicy.State
	old.Open(2)
	defer old.Close()
	started, resume := make(chan struct{}), make(chan struct{})
	defer first.Attach(2, func() []netip.Prefix {
		close(started)
		<-resume
		return ciVia
	})()
	done := make(chan []netip.Prefix)
	go func() { done <- old.Merge(nil) }()
	<-started
	next.Open(2)
	defer next.Close()
	old.Close()
	defer first.Attach(2, func() []netip.Prefix { return ciVia[1:] })()
	close(resume)
	if got := <-done; len(got) != 0 {
		t.Fatal("stale read", got)
	}
	if got := next.Merge(nil); !slices.Equal(got, ciVia[1:]) {
		t.Fatal("reused link", got)
	}
	detach := second.Attach(2, func() []netip.Prefix { return ciVia })
	if got := next.Merge(nil); !slices.Equal(got, ciVia) {
		t.Fatal("shared link", got)
	}
	detach()
	if got := next.Merge(nil); !slices.Equal(got, ciVia[1:]) {
		t.Fatal("remaining policy", got)
	}
}

func TestNativeLocalUpdate(t *testing.T) {
	lan := netip.PrefixFrom(netip.MustParseAddr(privateGateway), 24).Masked()
	peer := netip.AddrPortFrom(lan.Addr().Next(), 443)
	fault := errors.New("injected")
	for _, local := range []bool{true, false} {
		for _, fail := range []string{"", "close", "read", "change", "open"} {
			p, table := fakeNativePolicy(t, routeTable{{Link: 1, Dst: lan}: {}})
			p.cfg = transportConfig()
			p.cfg.TunnelLocal = !local
			p.cfg.TransportPeers = []netip.AddrPort{peer}
			p.live.RoutePolicy = p.cfg.RoutePolicy
			r := &nativeRouter{p: p, link: 2}
			p.links[r.link] = r
			if _, err := r.Set(1, []netip.Prefix{lan}, nil, netip.Addr{}, netip.Addr{}); err != nil {
				t.Fatal(err)
			}
			p.guard = &nativeGuard{p: p}
			var log []string
			var blocked, injected bool
			step := func(name string) error {
				log = append(log, name)
				if name == fail && !injected {
					injected = true
					return fault
				}
				return nil
			}
			p.ops.replace = func(_ *firewall, _ *policy, peers []netip.AddrPort, block bool) error {
				if !slices.Equal(peers, []netip.AddrPort{peer}) {
					t.Fatal("lost transport exception")
				}
				blocked = block
				if block {
					return step("close")
				}
				return step("open")
			}
			read, change := p.ops.read, p.ops.change
			p.ops.read = func(v4 bool, id uint32) (routeTable, error) {
				if !blocked {
					t.Fatal("route read before guard", log)
				}
				if err := step("read"); err != nil {
					return nil, err
				}
				return read(v4, id)
			}
			p.ops.change = func(row nativeRoute, add bool, id uint32) error {
				if !blocked || row.Link != r.link || add != local {
					t.Fatal("unexpected route change", log, row)
				}
				if err := step("change"); err != nil {
					return err
				}
				return change(row, add, id)
			}
			next := p.cfg.RoutePolicy
			next.TunnelLocal = local
			err := r.UpdatePolicy(next)
			if fail != "" {
				if !errors.Is(err, fault) || !blocked || !p.live.Pending {
					t.Fatal(fail, log, err)
				}
				if err = p.guard.SetBlock(false); err != nil || !blocked {
					t.Fatal("guard reopened during pending change", log, err)
				}
				err = r.UpdatePolicy(next)
			}
			if err != nil || blocked || p.live.Pending || log[0] != "close" || log[len(log)-1] != "open" {
				t.Fatal(local, fail, log, err)
			}
			pinned := nativeRoute{Link: 1, Dst: netip.PrefixFrom(peer.Addr(), peer.Addr().BitLen())}
			if !table[pinned].marked || slices.ContainsFunc(p.log.Routes, func(row nativeRoute) bool { return row.Link == r.link }) != local {
				t.Fatal("incorrect final routes", table)
			}
			n := len(log)
			if err = r.UpdatePolicy(next); err != nil || n != len(log) || p.cfg.TunnelLocal == local {
				t.Fatal("changed claim identity or repeated writes", log, err)
			}
		}
	}
}

func TestNativeLocalGuardLifetime(t *testing.T) {
	for _, temporary := range []bool{true, false} {
		p, _ := fakeNativePolicy(t, routeTable{})
		r := &nativeRouter{p: p, link: 2}
		p.links[r.link] = r
		if !temporary {
			p.guard = &nativeGuard{p: p, block: true}
		}
		var blocked bool
		p.ops.replace = func(_ *firewall, _ *policy, _ []netip.AddrPort, block bool) error {
			if !block {
				t.Fatal("weakened kill switch")
			}
			blocked = true
			return nil
		}
		fail := true
		p.ops.closeGuard = func(*firewall, *policy) error {
			if !temporary {
				t.Fatal("removed caller's guard")
			}
			blocked = false
			if fail {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		p.ops.metric = func(*policy, uint64, bool, bool) error {
			if !blocked {
				t.Fatal("unguarded route reconciliation")
			}
			return nil
		}
		next := tunx.RoutePolicy{TunnelLocal: true}
		if temporary {
			if err := r.UpdatePolicy(next); !errors.Is(err, io.ErrUnexpectedEOF) || !blocked || !p.live.Pending {
				t.Fatal("failed guard removal", err)
			}
			fail = false
		}
		if err := r.UpdatePolicy(next); err != nil || blocked == temporary || (p.guard == nil) != temporary {
			t.Fatal("guard lifetime", err)
		}
	}
}

// Each write of the journal reaches the disk, and a full plan has hundreds of
// routes: their number must not decide how often that happens.
func TestNativeManyRoutes(t *testing.T) {
	p, table := fakeNativePolicy(t, routeTable{})
	var saved journal
	writes, reads := 0, 0
	p.writeJournal = func(b []byte) error {
		writes++
		saved = journal{}
		return json.Unmarshal(b, &saved)
	}
	read, change := p.ops.read, p.ops.change
	p.ops.read = func(v4 bool, marker uint32) (routeTable, error) {
		reads++
		return read(v4, marker)
	}
	p.ops.change = func(row nativeRoute, add bool, marker uint32) error {
		if !slices.Contains(saved.Routes, row) {
			t.Fatal("changed before it was written down", row)
		}
		return change(row, add, marker)
	}
	r := &nativeRouter{p: p, link: 2, name: "test", done: make(chan struct{})}
	p.links[r.link] = r
	var via []netip.Prefix
	for i := range 300 {
		via = append(via, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i / 128), byte(i * 2), 0}), 24))
	}
	step := func(name string, routes int, do func() error) {
		t.Helper()
		writes, reads = 0, 0
		if err := do(); err != nil {
			t.Fatal(name, err)
		}
		if len(table) != routes || len(saved.Routes) != routes || writes > 4 || reads > 16 {
			t.Fatalf("%s: %d routes, %d written down, %d writes, %d reads", name, len(table), len(saved.Routes), writes, reads)
		}
	}
	set := func(version uint64, via []netip.Prefix) func() error {
		return func() error {
			_, err := r.Set(version, via, nil, netip.Addr{}, netip.Addr{})
			return err
		}
	}
	step("apply", len(via), set(1, via))
	step("withdraw", 0, set(2, nil))
	step("apply again", len(via), set(3, via))
	step("recover", 0, func() error { _, err := p.sweep(false); return err })
}

// The block that an owner left is in force at every moment until the guard of
// the next claim replaces it, whatever that one is to do.
func TestNativeKeptBlock(t *testing.T) {
	old := nativeRoute{Link: 2, Dst: netip.MustParsePrefix("192.0.2.0/24")}
	open := func(t *testing.T, was, keep bool) (*policy, routeTable, *[]bool, *int) {
		t.Helper()
		p, table := fakeNativePolicy(t, routeTable{})
		table[old] = observedRoute{marked: true}
		p.log = journal{Anchor: true, Routes: []nativeRoute{old}}
		p.log.Firewall.Block = was
		var installed []bool
		p.ops.replace = func(_ *firewall, p *policy, _ []netip.AddrPort, block bool) error {
			if len(installed) == 0 && !table[old].marked {
				t.Error("routes changed before the block was renewed")
			}
			installed = append(installed, block)
			return nil
		}
		closed := 0
		p.ops.closeGuard = func(*firewall, *policy) error { closed++; return nil }
		if was && keep {
			if _, err := p.takeOver(keep); err != nil {
				t.Fatal(err)
			}
		}
		return p, table, &installed, &closed
	}
	for _, block := range []bool{true, false} {
		p, table, installed, closed := open(t, true, true)
		if len(table) != 0 || !p.log.Anchor || !slices.Equal(*installed, []bool{true}) {
			t.Fatal(table, p.log, *installed)
		}
		// Changes of the policy before the guard opens keep blocking.
		if err := p.updatePolicy(tunx.RoutePolicy{TunnelLocal: true}); err != nil || slices.Contains(*installed, false) || *closed != 0 {
			t.Fatal(*installed, *closed, err)
		}
		g, err := p.openGuard(block)
		if err != nil || *closed != 0 || (*installed)[len(*installed)-1] != block {
			t.Fatal(*installed, *closed, err)
		}
		if _, err = p.openGuard(block); !errors.Is(err, fs.ErrExist) {
			t.Fatal(err)
		}
		if err = g.Close(); err != nil || *closed != 1 || p.guard != nil {
			t.Fatal(*closed, err)
		}
	}
	// Peers of this claim pass the block before the guard opens, and stay when
	// the claim ends without one.
	moved := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443")}
	kept, _, _, _ := open(t, true, true)
	var admitted []netip.AddrPort
	kept.ops.replace = func(_ *firewall, _ *policy, peers []netip.AddrPort, block bool) error {
		if !block {
			t.Error("opened the block")
		}
		admitted = peers
		return nil
	}
	if err := kept.updatePolicy(tunx.RoutePolicy{TransportPeers: moved}); err != nil || !slices.Equal(admitted, moved) {
		t.Fatal(admitted, err)
	}
	if _, err := kept.sweep(kept.guard.held); err != nil || !kept.log.Anchor || !slices.Equal(admitted, moved) {
		t.Fatal("the release changed the block", err)
	}
	// A guard that cannot open leaves the block.
	p, _, _, closed := open(t, true, true)
	p.ops.replace = func(*firewall, *policy, []netip.AddrPort, bool) error { return io.ErrUnexpectedEOF }
	if _, err := p.openGuard(false); !errors.Is(err, io.ErrUnexpectedEOF) || p.guard == nil || !p.guard.held || !p.guard.block || *closed != 0 {
		t.Fatal(err)
	}
	if _, err := p.sweep(p.guard.held); err != nil || !p.log.Anchor {
		t.Fatal("the release removed the block", err)
	}
}
