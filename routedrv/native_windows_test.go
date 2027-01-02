//go:build windows && (amd64 || arm64)

package routedrv

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx"
)

func addressNotifications(*testing.T) func() { return nil }

func TestWFPLayouts(t *testing.T) {
	if unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Offsetof(wfpFilter{}.context) != 152 || unsafe.Sizeof(condition{}) != 40 || unsafe.Sizeof(sublayer{}) != 72 || unsafe.Sizeof(provider{}) != 64 {
		t.Fatal("WFP layout does not match the 64-bit Windows SDK")
	}
	if unsafe.Sizeof(enumTemplate{}) != 72 || unsafe.Offsetof(enumTemplate{}.layer) != 8 || unsafe.Offsetof(enumTemplate{}.mask) != 56 {
		t.Fatal("FWPM_FILTER_ENUM_TEMPLATE0 layout does not match the 64-bit Windows SDK")
	}
}

func verifyGuard(t *testing.T, g tunx.Guard, block bool) {
	t.Helper()
	f := &g.(*nativeGuard).p.firewall
	var blocks int
	err := withEngine(func(h uintptr) error {
		if e := checkWFPContainers(h, true); e != nil {
			return e
		}
		for _, id := range f.ids {
			var rule *wfpFilter
			code, _, _ := getFilter.Call(h, uintptr(id), uintptr(unsafe.Pointer(&rule)))
			if code != 0 {
				t.Fatal(winStatus(getFilter.Name, code))
			}
			keys := firewallKeys(ciPolicy().PriorityBase)
			if (rule.flags&1 != 0) != block || rule.provider == nil || *rule.provider != keys.Provider || rule.sub != keys.Sublayer || (rule.layer != connect4 && rule.layer != connect6) {
				t.Fatal("wrong filter lifetime, owner or ALE direction")
			}
			if rule.action == fwpBlock {
				blocks++
				if rule.count == 0 != block {
					t.Fatalf("unexpected block filter with %d conditions", rule.count)
				}
			}
			_, _, _ = freeWFP.Call(uintptr(unsafe.Pointer(&rule)))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := 4
	if block {
		expected = 2
	}
	if blocks != expected {
		t.Fatalf("found %d block filters, want %d", blocks, expected)
	}
}

func guardRemoval(t *testing.T, g tunx.Guard) func() {
	t.Helper()
	ids := slices.Clone(g.(*nativeGuard).p.firewall.ids)
	return func() {
		var h windows.Handle
		code, _, _ := engineOpen.Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
		if code != 0 {
			t.Fatal(winStatus(engineOpen.Name, code))
		}
		defer func() {
			result, _, _ := engineClose.Call(uintptr(h))
			if result != 0 {
				t.Error(winStatus(engineClose.Name, result))
			}
		}()
		if e := checkWFPContainers(uintptr(h), false); e != nil {
			t.Fatal(e)
		}
		for _, id := range ids {
			var filter *wfpFilter
			code, _, _ = getFilter.Call(uintptr(h), uintptr(id), uintptr(unsafe.Pointer(&filter)))
			if code != uintptr(windows.FWP_E_FILTER_NOT_FOUND) {
				t.Fatalf("deleted filter %d: %#x", id, code)
			}
		}
	}
}

func boundIndex(fd uintptr, v4 bool) (int, error) {
	if v4 {
		// Winsock takes IP_UNICAST_IF in network order on set, but
		// returns the interface index in host order on get.
		return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIF)
	}
	return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIF)
}

func checkHostSettings(t *testing.T, link uint64) func(bool) {
	t.Helper()
	var before []windows.MibIpInterfaceRow
	for _, v4 := range []bool{true, false} {
		row, err := metricRow(link, v4)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, row)
	}
	return func(active bool) {
		for _, orig := range before {
			row, err := metricRow(link, orig.Family == windows.AF_INET)
			if err != nil {
				t.Fatal(err)
			}
			if active {
				// A recycled LUID must never receive the previous adapter's settings.
				p := claims.active[ciPolicy().PriorityBase]
				stale := metricBackup{Link: link, V4: orig.Family == windows.AF_INET, Metric: 91, GUID: "{00000000-0000-0000-0000-000000000000}"}
				p.log.Metrics = append(p.log.Metrics, stale)
				if err = p.restoreMetric(stale); err != nil {
					t.Fatal(err)
				}
				row, err = metricRow(link, stale.V4)
				if err != nil {
					t.Fatal(err)
				}
				if row.Metric != 1 || row.UseAutomaticMetric != 0 {
					t.Fatal("missing active interface metric")
				}
			} else if row.UseAutomaticMetric != orig.UseAutomaticMetric || row.UseAutomaticMetric == 0 && row.Metric != orig.Metric {
				t.Fatal("original interface metric missing")
			}
		}
	}
}

func damageGuard(t *testing.T, g tunx.Guard) {
	t.Helper()
	id := g.(*nativeGuard).p.firewall.ids[0]
	if err := withEngine(func(h uintptr) error {
		code, _, _ := filterDelete.Call(h, uintptr(id))
		return winStatus(filterDelete.Name, code)
	}); err != nil {
		t.Fatal(err)
	}
}

func verifyPeers(t *testing.T, g tunx.Guard, peers []netip.AddrPort) {
	t.Helper()
	counts := make(map[netip.AddrPort]int)
	f := &g.(*nativeGuard).p.firewall
	err := withEngine(func(h uintptr) error {
		for _, id := range f.ids {
			var filter *wfpFilter
			code, _, _ := getFilter.Call(h, uintptr(id), uintptr(unsafe.Pointer(&filter)))
			if code != 0 {
				return winStatus(getFilter.Name, code)
			}
			var a netip.Addr
			var port uint16
			for _, c := range unsafe.Slice(filter.conditions, filter.count) {
				switch c.key {
				case remoteAddress:
					if c.value.typ == fwpUint32 {
						var b [4]byte
						binary.BigEndian.PutUint32(b[:], uint32(c.value.value))
						a = netip.AddrFrom4(b)
					} else {
						// WFP_VALUE0 stores a pointer in its ABI union.
						ptr := *(**[16]byte)(unsafe.Pointer(&c.value.value))
						a = netip.AddrFrom16(*ptr)
					}
				case remotePort:
					port = uint16(c.value.value)
				}
			}
			if a.IsValid() {
				counts[netip.AddrPortFrom(a, port)]++
			}
			_, _, _ = freeWFP.Call(uintptr(unsafe.Pointer(&filter)))
		}
		return nil
	})
	if err != nil || len(counts) != len(peers) {
		t.Fatal(counts, peers, err)
	}
	for _, peer := range peers {
		if counts[peer] != 2 {
			t.Fatal("missing TCP/UDP peer", peer, counts)
		}
	}
}

// Windows 7 reports every entry as NETMGMT.
func TestLocalDelivery(t *testing.T) {
	for _, x := range []struct {
		dst                        string
		protocol, origin, loopback uint32
		want                       bool
	}{
		{"192.0.2.17/32", windows.MIB_IPPROTO_LOCAL, windows.NlroManual, 1, true},
		{"192.0.2.17/32", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 1, true},
		{"192.0.2.255/32", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 1, true},
		{"2001:db8::5/128", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 1, true},
		{"127.0.0.0/8", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 0, true},
		{"224.0.0.0/4", windows.MIB_IPPROTO_NETMGMT, windows.NlroWellKnown, 0, true},
		{"ff00::/8", windows.MIB_IPPROTO_LOCAL, windows.NlroManual, 0, true},
		{"224.0.0.251/32", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 0, false},
		{"192.0.2.0/24", windows.MIB_IPPROTO_LOCAL, windows.NlroManual, 0, false},
		{"203.0.113.9/32", windows.MIB_IPPROTO_NETMGMT, windows.NlroManual, 0, false},
	} {
		r := windows.MibIpForwardRow2{Protocol: x.protocol, Origin: x.origin, Loopback: uint8(x.loopback)}
		if got := deliversLocally(&r, netip.MustParsePrefix(x.dst)); got != x.want {
			t.Errorf("%s protocol %d origin %d: %v, want %v", x.dst, x.protocol, x.origin, got, x.want)
		}
	}
}

func TestWindowsStatus(t *testing.T) {
	for _, op := range []string{filterAdd.Name, "RegSetValueExW(Journal)"} {
		err := winError(op, windows.ERROR_ACCESS_DENIED)
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) || !strings.Contains(err.Error(), op) || !strings.Contains(err.Error(), "0x00000005") || !strings.Contains(err.Error(), "administrator") {
			t.Fatal(err)
		}
	}
}

func statefulUplink(*testing.T, string, netip.Addr) func(bool) { return func(bool) {} }

func saveCrashGuard(t *testing.T, g tunx.Guard) {
	t.Helper()
	data, err := json.Marshal(g.(*nativeGuard).p.firewall.ids)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("TUNX_CRASH_WITNESS"), data, 0600); err != nil {
		t.Fatal(err)
	}
}
func readCrashGuard(t *testing.T, path string) func() {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	g := &nativeGuard{p: new(policy)}
	if err = json.Unmarshal(data, &g.p.firewall.ids); err != nil {
		t.Fatal(err)
	}
	verifyGuard(t, g, true)
	return guardRemoval(t, g)
}

func TestDualStackUplink(t *testing.T) {
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if link.Flags&net.FlagLoopback == 0 {
			continue
		}
		lc := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
			if network != "udp6" {
				return fmt.Errorf("expected a dual-stack UDP socket, got %s", network)
			}
			if e := BindSocket(ciPolicy(), network, link.Index, raw); e != nil {
				return e
			}
			return socketOption(raw, func(fd uintptr) error {
				for _, v4 := range []bool{true, false} {
					index, e := boundIndex(fd, v4)
					if e != nil {
						return e
					}
					if index != link.Index {
						return fmt.Errorf("IPv4=%t uplink %d, want %d", v4, index, link.Index)
					}
				}
				return nil
			})
		}}
		conn, e := lc.ListenPacket(t.Context(), "udp", ":0")
		if e != nil {
			t.Fatal(e)
		}
		if e = conn.Close(); e != nil {
			t.Fatal(e)
		}
		return
	}
	t.Fatal("missing loopback")
}

func TestWFPTransactionCompletion(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated WFP session")
	}
	err := withEngine(func(h uintptr) error {
		failure := errors.New("abort this transaction")
		if e := transaction(h, func() error { return failure }); !errors.Is(e, failure) {
			return fmt.Errorf("abort: %w", e)
		}
		for range 2 {
			if e := transaction(h, func() error { return nil }); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Read the containers through a separate WFP session, including after the
// owner has exited and after recovery has discarded the journal's objects.
func checkWFPContainers(h uintptr, present bool) error {
	keys := firewallKeys(ciPolicy().PriorityBase)
	getProvider := wfp.NewProc("FwpmProviderGetByKey0")
	var pr *provider
	code, _, _ := getProvider.Call(h, uintptr(unsafe.Pointer(&keys.Provider)), uintptr(unsafe.Pointer(&pr)))
	if code == 0 {
		defer func() { _, _, _ = freeWFP.Call(uintptr(unsafe.Pointer(&pr))) }()
		if !present || pr.flags&1 == 0 {
			return fmt.Errorf("unexpected WFP provider, flags %#x", pr.flags)
		}
	} else if present || code != uintptr(windows.FWP_E_PROVIDER_NOT_FOUND) {
		return winStatus(getProvider.Name, code)
	}
	getSub := wfp.NewProc("FwpmSubLayerGetByKey0")
	var sub *sublayer
	code, _, _ = getSub.Call(h, uintptr(unsafe.Pointer(&keys.Sublayer)), uintptr(unsafe.Pointer(&sub)))
	if code == 0 {
		defer func() { _, _, _ = freeWFP.Call(uintptr(unsafe.Pointer(&sub))) }()
		if !present || sub.flags&1 == 0 || sub.provider == nil || *sub.provider != keys.Provider {
			return errors.New("unexpected WFP sublayer or owner")
		}
	} else if present || code != uintptr(windows.FWP_E_SUBLAYER_NOT_FOUND) {
		return winStatus(getSub.Name, code)
	}
	return nil
}

func TestWFPFilterLifetime(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated WFP session")
	}
	cfg := ciPolicy()
	claimPolicy(t, cfg)
	g := openGuard(t, cfg).(*nativeGuard)
	for _, block := range []bool{false, true, true, false} {
		if err := g.SetBlock(block); err != nil {
			t.Fatal(err)
		}
		verifyGuard(t, g, block)
		if ok, err := g.p.firewall.intact(g.p); err != nil || !ok {
			t.Fatalf("block=%t: intact=%t, err=%v", block, ok, err)
		}
	}
	// Simulate a restart with the journal and containers but no filters.
	p := g.p
	if err := withEngine(func(h uintptr) error {
		n, err := removeFilters(h, firewallKeys(cfg.PriorityBase), connectLayers[:])
		if err == nil && n != len(g.p.firewall.ids) {
			return fmt.Errorf("removed %d filters, want %d", n, len(g.p.firewall.ids))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Lose the first journal write after the containers have been removed.
	// The next recovery must tolerate the entire WFP hierarchy being absent.
	failure := errors.New("journal write failed")
	p.writeJournal = func([]byte) error { return failure }
	again := func() (Swept, error) {
		if err := p.load(); err != nil {
			return Swept{}, err
		}
		return p.sweep(false)
	}
	_, err := again()
	p.writeJournal = p.store.write
	if !errors.Is(err, failure) {
		t.Fatalf("first recovery: %v", err)
	}
	guardRemoval(t, g)()
	for range 2 {
		if swept, err := again(); err != nil || swept.Rules != 0 || p.log.Anchor {
			t.Fatalf("recovery: %+v, anchor=%t, err=%v", swept, p.log.Anchor, err)
		}
	}
}

func TestWFPFilterFlags(t *testing.T) {
	for _, block := range []bool{false, true} {
		for _, permit := range []bool{false, true} {
			rule := newWFPFilter(wfpKeys{}, nil, connect4, block, permit, nil)
			if (rule.flags&1 != 0) != block || !rule.activeFor(block) || rule.activeFor(!block) {
				t.Errorf("block=%t permit=%t: flags=%#x", block, permit, rule.flags)
			}
			rule.flags |= 0x20
			if rule.activeFor(block) {
				t.Error("disabled filter reported active")
			}
		}
	}
}

// The local networks pass the block, but a resolver there does not.
func TestWFPLocalNetworks(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("fe80::/10")}
	for _, c := range []struct {
		layer  windows.GUID
		local  []netip.Prefix
		block  bool
		permit int
	}{{connect4, local, true, 2}, {connect6, local, true, 1}, {connect6, local[:2], true, 0}, {connect4, nil, true, 0}, {connect4, local, false, 0}} {
		var pin runtime.Pinner
		permits, dns := 0, 0
		for _, f := range portFilters(&pin, wfpKeys{}, nil, c.layer, c.local, c.block) {
			conds := unsafe.Slice(f.conditions, f.count)
			switch {
			case f.action == fwpPermit && f.weight.value == 5 && len(conds) == 1 && conds[0].key == remoteAddress:
				permits++
			case f.action == fwpBlock && f.weight.value == 10 && conds[0].key == remotePort && conds[0].value.value == 53:
				dns++
			default:
				t.Errorf("%+v", f)
			}
		}
		pin.Unpin()
		want := 2 // TCP and UDP
		if c.block && c.permit == 0 {
			want = 0
		}
		if permits != c.permit || dns != want {
			t.Errorf("%+v: %d permits, %d for DNS", c, permits, dns)
		}
	}
}
