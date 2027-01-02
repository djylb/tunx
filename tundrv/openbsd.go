//go:build openbsd

package tundrv

import (
	"encoding/binary"
	"io"
	"net/netip"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// scopedRoute is zero: routes are not bound to an interface here.
const scopedRoute = 0

func initPacketHeader(int) error { return nil } // tun(4) always supplies the address family.

// RTAX_IFP selects the interface. An AF_LINK gateway would describe a
// neighbor entry on OpenBSD. Use an unspecified IP as the direct gateway.
func setRouteInterface(addrs *[unix.RTAX_MAX]route.Addr, p *platform, dst netip.Addr) {
	addrs[unix.RTAX_IFP] = &route.LinkAddr{Index: p.index}
	if dst.Is4() {
		addrs[unix.RTAX_GATEWAY] = &route.Inet4Addr{}
	} else {
		addrs[unix.RTAX_GATEWAY] = &route.Inet6Addr{}
	}
}
func directGateway(msg *route.RouteMessage, _ int) bool {
	return routeIP(msg.Addrs[unix.RTAX_GATEWAY]).IsUnspecified()
}

// OpenBSD allows identical prefixes at different priorities. Pin both add
// and delete to RTP_STATIC, and check all priorities before inserting.
const (
	staticPriority = 8
	priorityOffset = unsafe.Offsetof(unix.RtMsghdr{}.Priority)
)

func marshalRoute(m *route.RouteMessage, prefix netip.Prefix) ([]byte, error) {
	if m.Type == unix.RTM_ADD {
		af := unix.AF_INET
		if prefix.Addr().Is6() {
			af = unix.AF_INET6
		}
		rib, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
		if err != nil {
			return nil, err
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
		if err != nil {
			return nil, err
		}
		for _, msg := range msgs {
			if rm, ok := msg.(*route.RouteMessage); ok && routePrefix(rm) == prefix {
				return nil, unix.EEXIST
			}
		}
	}
	b, err := m.Marshal()
	if err == nil {
		b[priorityOffset] = staticPriority
	}
	return b, err
}

// The route parser omits rtm_priority. Select our priority before parsing
// so a replacement at another priority is never reported as still owned.
func parseOwnedRoutes(rib []byte) ([]route.Message, error) {
	selected := rib[:0]
	for len(rib) > 0 {
		if len(rib) < 2 {
			return nil, io.ErrUnexpectedEOF
		}
		size := int(binary.NativeEndian.Uint16(rib))
		if size <= int(priorityOffset) || size > len(rib) {
			return nil, io.ErrUnexpectedEOF
		}
		if rib[priorityOffset] == staticPriority {
			selected = append(selected, rib[:size]...)
		}
		rib = rib[size:]
	}
	return route.ParseRIB(route.RIBTypeRoute, selected)
}
