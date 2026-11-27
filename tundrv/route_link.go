//go:build darwin || freebsd

package tundrv

import (
	"net/netip"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func setRouteInterface(addrs *[unix.RTAX_MAX]route.Addr, p *platform, _ netip.Addr) {
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: p.index, Name: p.name}
}

func directGateway(msg *route.RouteMessage, index int) bool {
	gw, ok := msg.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
	return ok && gw.Index == index
}

func marshalRoute(m *route.RouteMessage, _ netip.Prefix) ([]byte, error) { return m.Marshal() }

func parseOwnedRoutes(rib []byte) ([]route.Message, error) {
	return route.ParseRIB(route.RIBTypeRoute, rib)
}
