//go:build windows && integration

package tundrv

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

func openWindowsSwitchTest(t *testing.T, suffix string) *dev {
	t.Helper()
	if !elevated() {
		t.Fatal("requires an elevated process")
	}
	name := switchTestName(suffix)
	device, err := new(Driver).OpenTUN(tunx.TunConfig{Name: name, MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	d := device.(*dev)
	t.Cleanup(func() {
		if err := closeWindowsSwitchDevice(d); err != nil {
			t.Error(err)
		}
		if _, err := net.InterfaceByName(name); err == nil {
			t.Error("test interface still present")
		}
		o := winOps{luid: d.plat.luid}
		state, err := o.Inspect()
		if err != nil || len(state.Addresses)+len(state.Routes) != 0 {
			t.Errorf("test interface address or route cleanup incomplete: %v", err)
		}
	})
	return d
}

type windowsDeletion struct {
	luid   uint64
	v4, v6 chan struct{}
}

var notifyWindowsDeletion = windows.NewCallback(func(context unsafe.Pointer, row *windows.MibIpInterfaceRow, change uint32) uintptr {
	const mibDeleteInstance = 2
	wait := (*windowsDeletion)(context)
	if change != mibDeleteInstance || row == nil || row.InterfaceLuid != wait.luid {
		return 0
	}
	var done chan struct{}
	switch row.Family {
	case windows.AF_INET:
		done = wait.v4
	case windows.AF_INET6:
		done = wait.v6
	default:
		return 0
	}
	select {
	case done <- struct{}{}:
	default:
	}
	return 0
})

func closeWindowsSwitchDevice(d *dev) (err error) {
	// GetAdaptersAddresses with INCLUDE_ALL_INTERFACES can still return an
	// adapter row while Windows tears down IP. Observe both IP deletions.
	wait := &windowsDeletion{luid: d.plat.luid, v4: make(chan struct{}, 1), v6: make(chan struct{}, 1)}
	var pin runtime.Pinner
	pin.Pin(wait)
	defer pin.Unpin()
	var subscription windows.Handle
	if err := windows.NotifyIpInterfaceChange(windows.AF_UNSPEC, notifyWindowsDeletion, unsafe.Pointer(wait), false, &subscription); err != nil {
		return errors.Join(err, d.Close())
	}
	defer func() { err = errors.Join(err, windows.CancelMibChangeNotify2(subscription)) }()
	err = d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, entry := range []struct {
		family uint16
		done   <-chan struct{}
	}{{windows.AF_INET, wait.v4}, {windows.AF_INET6, wait.v6}} {
		row := windows.MibIpInterfaceRow{Family: entry.family, InterfaceLuid: d.plat.luid}
		readErr := windows.GetIpInterfaceEntry(&row)
		if errors.Is(readErr, windows.ERROR_NOT_FOUND) {
			continue
		}
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		select {
		case <-entry.done:
		case <-ctx.Done():
			return errors.Join(err, errors.New("missing test interface IP deletion notification"), ctx.Err())
		}
	}
	return err
}

// Describe raw effective DNS and the presence of configured sources before
// any test address, route or DNS is written.
func TestSwitchWindowsInitialDNS(t *testing.T) {
	d := openWindowsSwitchTest(t, "probe")
	servers, err := d.plat.effectiveDNS()
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, a := range servers {
		values = append(values, windowsDNSValue(a))
	}
	t.Logf("initial effective DNS values (ordered): %v", values)

	id, err := d.plat.dnsInterface()
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"Tcpip", "Tcpip6"} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsRegistryPath(service, id), registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			t.Logf("%s interface DNS settings: key absent", service)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		logWindowsDNSSources(t, service, key)
	}
	if got, err := d.plat.DNS(); err != nil || len(got) != 0 {
		t.Fatalf("fresh interface has configured DNS: %v", err)
	}
}

func windowsDNSValue(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	b := a.As16()
	if systemDNSFallback(a) {
		return "IPv6 site-local fallback #" + strconv.Itoa(int(b[15]))
	}
	if a.IsLinkLocalUnicast() {
		return "other IPv6 link-local"
	}
	return "other IPv6"
}

func logWindowsDNSSources(t *testing.T, service string, key registry.Key) {
	t.Helper()
	defer func() {
		if err := key.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, name := range []string{"NameServer", "ProfileNameServer", "DhcpNameServer", "Dhcpv6DNSServers"} {
		size, typ, err := key.GetValue(name, nil)
		switch {
		case errors.Is(err, registry.ErrNotExist):
			t.Logf("%s %s: absent", service, name)
		case err != nil:
			t.Fatal(err)
		case typ == registry.SZ || typ == registry.EXPAND_SZ:
			value, _, err := key.GetStringValue(name)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s %s: string, empty=%t", service, name, value == "")
		default:
			t.Logf("%s %s: registry type=%d, bytes=%d", service, name, typ, size)
		}
	}
}

var errWindowsSwitchFault = errors.New("injected switch failure")

// Run each operation against the real adapter unless it is the selected
// failure. Only the first call at that position can fail, so rollback uses
// the native operations.
type windowsSwitchFault struct {
	winOps
	dns       *platform
	at, calls int
}

func (o *windowsSwitchFault) fail() bool {
	o.calls++
	return o.calls == o.at
}

func (o *windowsSwitchFault) Inspect() (ifplan.Observed, error) {
	if o.fail() {
		return ifplan.Observed{}, errWindowsSwitchFault
	}
	return o.winOps.Inspect()
}

func (o *windowsSwitchFault) AddAddr(a netip.Prefix) error {
	if o.fail() {
		return errWindowsSwitchFault
	}
	return o.winOps.AddAddr(a)
}

func (o *windowsSwitchFault) DelAddr(a netip.Prefix) error {
	if o.fail() {
		return errWindowsSwitchFault
	}
	return o.winOps.DelAddr(a)
}

func (o *windowsSwitchFault) AddRoute(r tunx.Route) error {
	if o.fail() {
		return errWindowsSwitchFault
	}
	return o.winOps.AddRoute(r)
}

func (o *windowsSwitchFault) DelRoute(r tunx.Route) error {
	if o.fail() {
		return errWindowsSwitchFault
	}
	return o.winOps.DelRoute(r)
}

func (o *windowsSwitchFault) DNS() ([]netip.Addr, error) {
	if o.fail() {
		return nil, errWindowsSwitchFault
	}
	return o.dns.DNS()
}

func (o *windowsSwitchFault) SetDNS(servers []netip.Addr) error {
	if o.fail() {
		// Publish the IPv4 change and keep the previous IPv6 servers.
		current, err := o.dns.DNS()
		if err != nil {
			return err
		}
		partial := []netip.Addr{servers[0]}
		for _, a := range current {
			if a.Is6() {
				partial = append(partial, a)
			}
		}
		if err := o.dns.SetDNS(partial); err != nil {
			return err
		}
		return errWindowsSwitchFault
	}
	return o.dns.SetDNS(servers)
}

func TestSwitchWindowsRollback(t *testing.T) {
	var peerDone chan error
	t.Cleanup(func() {
		if peerDone != nil {
			if err := <-peerDone; err != nil {
				t.Error(err)
			}
		}
	})
	d := openWindowsSwitchTest(t, "txn")
	native := winOps{luid: d.plat.luid}
	initialDNS, err := d.plat.DNS()
	if err != nil {
		t.Fatal(err)
	}
	anchor := tunx.Plan{
		Source:    "anchor",
		Addresses: []netip.Prefix{netip.MustParsePrefix("2001:db8:42::9/128")},
		Routes:    tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("2001:db8:45::1/128")}),
	}
	if _, err := d.Switch(1, anchor); err != nil {
		t.Fatal(err)
	}
	anchorState, err := native.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	peerDone = make(chan error, 1)
	conn := windowsTestTCP(t, d, anchor.Addresses[0].Addr(), anchor.Routes[0].Dst.Addr(), peerDone)
	checkWindowsTCP(t, conn, 1)
	old := tunx.Plan{
		Source:    "first",
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.65/32"), netip.MustParsePrefix("2001:db8:42::1/128")},
		Routes:    tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("198.51.100.64/26"), netip.MustParsePrefix("2001:db8:43::/64")}),
		DNS:       []netip.Addr{netip.MustParseAddr("192.0.2.66"), netip.MustParseAddr("2001:db8:42::2")},
	}
	next := tunx.Plan{
		Source:    old.Source,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.67/32"), netip.MustParsePrefix("2001:db8:42::3/128")},
		Routes:    tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("203.0.113.128/25"), netip.MustParsePrefix("2001:db8:44::/64")}),
		Exclude:   []netip.Prefix{netip.MustParsePrefix("203.0.113.128/26"), netip.MustParsePrefix("2001:db8:44::/65")},
		DNS:       []netip.Addr{netip.MustParseAddr("192.0.2.68"), netip.MustParseAddr("2001:db8:42::4")},
	}
	if _, err := d.Switch(2, old); err != nil {
		t.Fatal(err)
	}
	before, err := native.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range []string{
		"inspect", "read DNS", "add IPv4 address", "add IPv6 address",
		"add IPv4 route", "add IPv6 route", "verify additions", "partial DNS write",
		"verify DNS write", "remove IPv4 route", "remove IPv6 route",
		"remove IPv4 address", "remove IPv6 address", "verify paths", "verify DNS",
	} {
		t.Run(step, func(t *testing.T) {
			fault := &windowsSwitchFault{winOps: native, dns: &d.plat, at: i + 1}
			got, err := d.plat.plan.Switch(fault, fault, 3, next)
			failure, ok := errors.AsType[*tunx.SwitchError](err)
			if !ok || !errors.Is(failure.Err, errWindowsSwitchFault) || failure.Rollback != nil || got != (tunx.Applied{}) {
				t.Fatalf("unexpected switch failure: %v, %v", got, err)
			}
			after, err := native.Inspect()
			if err != nil || !maps.Equal(before.Addresses, after.Addresses) || !maps.Equal(before.Routes, after.Routes) {
				t.Fatalf("interface state did not roll back: %v", err)
			}
			if got, err := d.plat.DNS(); err != nil || !slices.Equal(got, old.DNS) {
				t.Fatalf("interface DNS did not roll back: %v", err)
			}
			checkWindowsTCP(t, conn, byte(i+2))
		})
	}
	if t.Failed() {
		return
	}
	// Transfer the changed settings to a second source, then withdraw it.
	next.Source = "second"
	got, err := d.Switch(3, tunx.Plan{Source: old.Source}, next)
	if err != nil || got != (tunx.Applied{V4: 3, V6: 3}) {
		t.Fatalf("dual-stack switch: %v, %v", got, err)
	}
	checkWindowsTCP(t, conn, 42)
	for _, p := range next.Addresses {
		if !hasAddr(native.luid, p.Addr()) {
			t.Error("new address missing")
		}
	}
	for _, p := range next.Exclude {
		if hasRoute(native.luid, p) {
			t.Error("excluded route was installed")
		}
	}
	for _, r := range next.Routes {
		if hasRoute(native.luid, r.Dst) {
			t.Error("unsplit route was installed")
		}
	}
	for _, p := range []netip.Prefix{netip.MustParsePrefix("203.0.113.192/26"), netip.MustParsePrefix("2001:db8:44:0:8000::/65")} {
		if !hasRoute(native.luid, p) {
			t.Error("retained route missing")
		}
	}
	if _, err := d.Switch(4, tunx.Plan{Source: next.Source}); err != nil {
		t.Fatal(err)
	}
	checkWindowsTCP(t, conn, 43)
	after, err := native.Inspect()
	if err != nil || !maps.Equal(anchorState.Addresses, after.Addresses) || !maps.Equal(anchorState.Routes, after.Routes) {
		t.Fatalf("withdrawal changed the remaining source: %v", err)
	}
	if got, err := d.plat.DNS(); err != nil || !slices.Equal(got, initialDNS) {
		t.Fatalf("withdrawal did not restore initial DNS: %v", err)
	}
	if _, err := d.Switch(5, old); err != nil {
		t.Fatal(err)
	}
	if err := d.plat.close(); err != nil {
		t.Fatal(err)
	}
	if got, err := d.plat.DNS(); err != nil || !slices.Equal(got, initialDNS) {
		t.Fatalf("close did not restore initial DNS: %v", err)
	}
	id, err := d.plat.dnsInterface()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := configuredDNS(id); err != nil || len(got) != 0 {
		t.Fatalf("close left explicit DNS configured: %v", err)
	}
}

func TestSwitchWindowsForeignDNS(t *testing.T) {
	d := openWindowsSwitchTest(t, "foreign")
	assertConflict := func(t *testing.T) {
		t.Helper()
		requested := tunx.Plan{Source: "test", DNS: []netip.Addr{netip.MustParseAddr("2001:db8:42::6")}}
		got, err := d.Switch(1, requested)
		failure, ok := errors.AsType[*tunx.SwitchError](err)
		if !ok || failure.Operation != "read DNS" || got != (tunx.Applied{}) {
			t.Fatalf("external DNS should prevent switch: %v, %v", got, err)
		}
	}
	fallback := netip.AddrFrom16([16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 1})
	for name, external := range map[string][]netip.Addr{
		"IPv4 static":       {netip.MustParseAddr("192.0.2.70")},
		"IPv6 static":       {netip.MustParseAddr("2001:db8:42::5")},
		"explicit fallback": {fallback},
	} {
		t.Run(name, func(t *testing.T) {
			if err := d.plat.SetDNS(external); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.plat.SetDNS(nil); err != nil {
					t.Error(err)
				}
			})
			assertConflict(t)
			if got, err := d.plat.DNS(); err != nil || !slices.Equal(got, external) {
				t.Fatalf("external DNS settings changed: %v", err)
			}
		})
	}
	for _, source := range []struct{ service, value string }{
		{"Tcpip", "DhcpNameServer"},
		{"Tcpip6", "Dhcpv6DNSServers"},
		{"Tcpip6", "ProfileNameServer"},
	} {
		t.Run(source.value, func(t *testing.T) {
			id, err := d.plat.dnsInterface()
			if err != nil {
				t.Fatal(err)
			}
			key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, dnsRegistryPath(source.service, id), registry.SET_VALUE|registry.QUERY_VALUE)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := key.Close(); err != nil {
					t.Error(err)
				}
			}()
			switch source.value {
			case "Dhcpv6DNSServers":
				b := fallback.As16()
				err = key.SetBinaryValue(source.value, b[:])
			case "DhcpNameServer":
				err = key.SetStringValue(source.value, netip.MustParseAddr("192.0.2.70").String())
			default:
				err = key.SetStringValue(source.value, fallback.String())
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := key.DeleteValue(source.value); err != nil {
					t.Error(err)
				}
			}()
			assertConflict(t)
			if _, _, err := key.GetValue(source.value, nil); err != nil {
				t.Fatalf("external DNS setting disappeared: %v", err)
			}
		})
	}
}
