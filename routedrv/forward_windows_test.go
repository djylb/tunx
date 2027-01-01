//go:build windows && (amd64 || arm64)

package routedrv

import (
	"net/netip"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestForwardRule(t *testing.T) {
	a, b := netip.MustParsePrefix("192.168.23.0/24"), netip.MustParsePrefix("10.23.0.0/16")
	r := ForwardRule{Source: a, Destination: b, Incoming: 3, Outgoing: 4}
	if !r.valid() {
		t.Fatal("valid path rejected")
	}
	for _, bad := range []ForwardRule{{}, {a, b, 0, 4}, {a, b, 3, 0}, {a, b, 3, 3}, {a, netip.MustParsePrefix("0.0.0.0/0"), 3, 4}, {a, netip.MustParsePrefix("2001:db8::/32"), 3, 4}} {
		if bad.valid() {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestForwardFilterScope(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		family   int
		mask     uint32
	}{
		{"192.168.1.0/24", "10.20.0.0/16", 0, 0x100},
		{"fd01::/64", "fd02::/64", 1, 0x101},
	} {
		var pin runtime.Pinner
		r := ForwardRule{netip.MustParsePrefix(tc.src), netip.MustParsePrefix(tc.dst), 7, 9}
		if !r.valid() {
			t.Fatal(r)
		}
		allow := forwardFilter(&pin, wfpKeys{}, nil, r, tc.family == 1)
		link := ForwardInterface{LUID: 7, IPv6: tc.family == 1}
		deny := forwardFilter(&pin, wfpKeys{}, nil, ForwardGuard{Interface: link}.filter(), link.IPv6)
		out := forwardFilter(&pin, wfpKeys{}, nil, ForwardGuard{Interface: link, Outgoing: true}.filter(), link.IPv6)
		if out.action != fwpBlock || out.count != 1 || out.conditions.key != forwardInterface || out.weight != deny.weight || out.layer != deny.layer {
			t.Fatal("incorrect guard of outgoing packets")
		}
		if allow.action != fwpPermit || deny.action != fwpBlock || deny.count != 1 || deny.conditions.key != localInterface || allow.count != 4 || allow.weight.value <= deny.weight.value || allow.layer != forwardLayers[tc.family] || deny.layer != allow.layer {
			t.Fatal("incorrect scope or priority")
		}
		conds := unsafe.Slice(allow.conditions, allow.count)
		for i, key := range []windows.GUID{sourceAddress, destinationAddress, localInterface, forwardInterface} {
			typ := uint32(fwpUint64)
			if i < 2 {
				typ = tc.mask
			}
			if conds[i].key != key || conds[i].value.typ != typ || conds[i].match != 0 {
				t.Fatal("condition", i)
			}
		}
		pin.Unpin()
	}
}
