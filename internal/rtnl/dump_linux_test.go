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

// TestDumpRequestLayout checks each dump request against the header the
// kernel parses for it: nlmsghdr, then exactly the type's fixed header with
// no trailing bytes that would be read as attributes.
func TestDumpRequestLayout(t *testing.T) {
	for _, c := range []struct {
		get  uint16
		body int // sizeof the kernel's fixed header (nlmsg_parse hdrlen)
	}{
		{unix.RTM_GETLINK, 16},  // struct ifinfomsg
		{unix.RTM_GETADDR, 8},   // struct ifaddrmsg
		{unix.RTM_GETROUTE, 12}, // struct rtmsg
		{unix.RTM_GETRULE, 12},  // struct fib_rule_hdr
		{unix.RTM_GETNEIGH, 12}, // struct ndmsg
	} {
		msg := dumpRequest(c.get, unix.AF_INET6, 7)
		if want := unix.SizeofNlMsghdr + c.body; len(msg) != want {
			t.Fatalf("type %d: length %d, want %d", c.get, len(msg), want)
		}
		if got := ne.Uint32(msg[0:4]); int(got) != len(msg) {
			t.Fatalf("type %d: nlmsg_len %d, want %d", c.get, got, len(msg))
		}
		if ne.Uint16(msg[4:6]) != c.get || ne.Uint16(msg[6:8]) != unix.NLM_F_REQUEST|unix.NLM_F_DUMP || ne.Uint32(msg[8:12]) != 7 {
			t.Fatalf("type %d: header % x", c.get, msg[:16])
		}
		if msg[16] != unix.AF_INET6 {
			t.Fatalf("type %d: family byte %d", c.get, msg[16])
		}
		// nlmsg_attrlen: payload after the fixed header, which the kernel
		// parses as attributes; it must be empty.
		if rest := len(msg) - unix.SizeofNlMsghdr - (c.body+3)&^3; rest != 0 {
			t.Fatalf("type %d: %d bytes of attribute space", c.get, rest)
		}
		for _, b := range msg[17:] {
			if b != 0 {
				t.Fatalf("type %d: non-zero padding % x", c.get, msg)
			}
		}
	}
}

func TestIncompleteRoute(t *testing.T) {
	header := msgBytes(&unix.RtMsg{Family: unix.AF_INET, Type: unix.RTN_UNICAST})
	for _, body := range [][]byte{
		attr(append([]byte(nil), header...), unix.RTA_GATEWAY, []byte{1}),
		append(append([]byte(nil), header...), 1),
		msgBytes(&unix.RtMsg{Family: unix.AF_INET, Dst_len: 24}),
	} {
		if _, ok := parseRoute(body); ok {
			t.Fatal("incomplete route accepted")
		}
	}
}
