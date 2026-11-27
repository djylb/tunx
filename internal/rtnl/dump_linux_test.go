//go:build linux

package rtnl

import (
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCrossFamilyGatewayIsNotOnLink(t *testing.T) {
	via := netip.MustParseAddr("fe80::99")
	gw := ne.AppendUint16(nil, unix.AF_INET6)
	gw = append(gw, via.AsSlice()...)
	b := msgBytes(&unix.RtMsg{Family: unix.AF_INET, Type: unix.RTN_UNICAST})
	r, ok := parseRoute(attr(append([]byte(nil), b...), unix.RTA_VIA, gw))
	if !ok || r.gateway != via {
		t.Fatalf("gateway %v, valid %t", r.gateway, ok)
	}
}

func TestRouteDumpsAgree(t *testing.T) {
	fd, err := socket()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3}); err != nil {
		t.Fatal(err)
	}
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		raw, err := dump(fd, unix.RTM_GETROUTE, unix.RTM_NEWROUTE, fam)
		if err != nil {
			t.Fatal(err)
		}
		var want []routeEntry
		for _, b := range raw {
			if e, ok := parseRoute(b); ok {
				want = append(want, e)
			}
		}
		got, err := dumpRoutes(fd, fam)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("family %d: routes %v, %v; raw routes %v", fam, got, err, want)
		}
	}
}
