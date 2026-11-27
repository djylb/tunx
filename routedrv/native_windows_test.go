//go:build windows && (amd64 || arm64)

package routedrv

import (
	"math/bits"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx"
)

func addressNotifications(*testing.T) func() { return nil }

func TestWFPLayouts(t *testing.T) {
	if unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Offsetof(wfpFilter{}.context) != 152 || unsafe.Sizeof(condition{}) != 40 || unsafe.Sizeof(sublayer{}) != 72 || unsafe.Sizeof(wfpSession{}) != 72 {
		t.Fatal("WFP layout does not match the 64-bit Windows SDK")
	}
}

var getFilter = wfp.NewProc("FwpmFilterGetById0")

func verifyGuard(t *testing.T, g tunx.Guard, block bool) {
	t.Helper()
	f := &g.(*nativeGuard).firewall
	var blocks int
	for _, id := range f.ids {
		var rule *wfpFilter
		code, _, _ := getFilter.Call(uintptr(f.engine), uintptr(id), uintptr(unsafe.Pointer(&rule)))
		if code != 0 {
			t.Fatal(winStatus(code))
		}
		if rule.action == fwpBlock {
			blocks++
			if rule.count == 0 != block {
				t.Fatalf("unexpected block filter with %d conditions", rule.count)
			}
		}
		_, _, _ = freeWFP.Call(uintptr(unsafe.Pointer(&rule)))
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
	ids := slices.Clone(g.(*nativeGuard).firewall.ids)
	return func() {
		var h windows.Handle
		code, _, _ := engineOpen.Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
		if code != 0 {
			t.Fatal(winStatus(code))
		}
		defer func() {
			result, _, _ := engineClose.Call(uintptr(h))
			if result != 0 {
				t.Error(winStatus(result))
			}
		}()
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
		n, e := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31)
		return int(bits.ReverseBytes32(uint32(n))), e
	}
	return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31)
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
				if row.Metric != 1 || row.UseAutomaticMetric != 0 {
					t.Fatal("missing active interface metric")
				}
			} else if row.UseAutomaticMetric != orig.UseAutomaticMetric || row.UseAutomaticMetric == 0 && row.Metric != orig.Metric {
				t.Fatal("original interface metric missing")
			}
		}
	}
}
