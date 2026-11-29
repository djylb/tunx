//go:build darwin || openbsd || freebsd

package tundrv

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// routedVia reports whether the main table has p on interface index.
func routedVia(t *testing.T, p netip.Prefix, index int) bool {
	t.Helper()
	af := syscall.AF_INET
	if p.Addr().Is6() {
		af = syscall.AF_INET6
	}
	rib, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index != index || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		if routePrefix(rm) == p {
			return true
		}
	}
	return false
}

// TestNativeTUNRoot creates a TUN, sets addresses and routes on it,
// changes them and closes it (root only; it touches nothing but its own
// interface).
func TestNativeTUNRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if c := (&Driver{}).Detect(); !c.TUN {
		t.Fatalf("TUN not detected: %v", c.WhyTUN)
	}
	pd, err := (&Driver{}).OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	x := pd.(*dev)
	ifi, err := net.InterfaceByName(x.name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = pd.Close()
		if _, err := net.InterfaceByName(x.name); err == nil {
			t.Errorf("%s still exists after Close", x.name)
		}
	}()
	if ifi.MTU != 1400 || ifi.Flags&net.FlagUp == 0 {
		t.Fatalf("interface %+v", ifi)
	}
	// Subscribe before Configure so a DAD completion between readbacks
	// cannot be lost. A tentative IPv6 address is retried at the same version.
	routeFD, err := sock(unix.AF_ROUTE, unix.SOCK_RAW)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(routeFD, true); err != nil {
		_ = unix.Close(routeFD)
		t.Fatal(err)
	}
	changes := os.NewFile(uintptr(routeFD), "route notifications")
	defer func() { _ = changes.Close() }()
	waitForChange := func() error {
		var msg [2048]byte
		_, err := changes.Read(msg[:])
		return err
	}
	// Bound the whole DAD wait even when unrelated route messages keep arriving.
	if err := changes.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	a4, a6, r4, r6, cf := configureDualStack(t, pd, x, waitForChange)
	if _, owned := x.OwnedRoutes(); slices.Contains(owned, a6.Masked()) {
		t.Fatalf("claimed kernel-managed IPv6 prefix %s", a6.Masked())
	}
	as, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range as {
		got = append(got, a.String())
	}
	if !slices.Contains(got, a4.String()) || !slices.Contains(got, a6.String()) {
		t.Fatalf("addresses %v", got)
	}
	for _, p := range []netip.Prefix{r4, r6, a4.Masked(), a6.Masked()} {
		if !routedVia(t, p, ifi.Index) {
			t.Fatalf("no route %v via %s", p, x.name)
		}
	}
	if err := echoIPv4(pd, netip.AddrPortFrom(r4.Addr().Next(), 12345)); err != nil {
		t.Fatal(err)
	}
	// Pass an independently owned descriptor to the unprivileged API.
	raw, err := nativeFile(x).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var dup int
	var dupErr error
	if err = raw.Control(func(fd uintptr) { dup, dupErr = unix.Dup(int(fd)) }); err != nil || dupErr != nil {
		t.Fatal(errors.Join(err, dupErr))
	}
	inherited, err := new(Driver).OpenTUNFD(dup, tunx.TunConfig{Name: x.name, MTU: x.MTU()}, tunx.FDOptions{PacketInfo: true})
	if err != nil {
		_ = unix.Close(dup)
		t.Fatal(err)
	}
	echoErr := echoIPv4(inherited, netip.AddrPortFrom(r4.Addr().Next(), 12345))
	if err = errors.Join(echoErr, inherited.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := cf.Configure(2, []netip.Prefix{a4}, nil); err != nil {
		t.Fatal(err)
	}
	if routedVia(t, r4, ifi.Index) || routedVia(t, r6, ifi.Index) {
		t.Fatal("removed routes still present")
	}
	// The kernel expires the connected prefix after its last address is removed.
	if err := changes.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for routedVia(t, a6.Masked(), ifi.Index) {
		if err := waitForChange(); err != nil {
			t.Fatalf("waiting for removal of %s on %s: %v", a6.Masked(), x.name, err)
		}
	}
	if got, err := cf.Configure(3, nil, nil); err != nil || got != (tunx.Applied{V4: 3, V6: 3}) {
		t.Fatalf("clear plan: %+v, %v", got, err)
	}
	if a, r := x.OwnedRoutes(); len(a) != 0 || len(r) != 0 {
		t.Fatalf("still owned: %v, %v", a, r)
	}
	if _, err := cf.Configure(2, nil, nil); !errors.Is(err, tunx.ErrStaleVersion) {
		t.Fatalf("stale version: %v", err)
	}
}
