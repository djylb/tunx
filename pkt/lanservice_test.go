package pkt_test

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/pkt"
)

var (
	routerLL = netip.MustParseAddr("fe80::1")
	hostLL   = netip.MustParseAddr("fe80::2")
	magic    = []byte{99, 130, 83, 99}
)

// bootp builds a BOOTP/DHCP body for the client MAC with the given options.
func bootp(op byte, xid uint32, ciaddr, yiaddr netip.Addr, client pkt.MAC, giaddr uint32, opts ...[]byte) []byte {
	m := make([]byte, 240, 300)
	m[0], m[1], m[2] = op, 1, 6
	binary.BigEndian.PutUint32(m[4:], xid)
	if ciaddr.IsValid() {
		a := ciaddr.As4()
		copy(m[12:], a[:])
	}
	if yiaddr.IsValid() {
		a := yiaddr.As4()
		copy(m[16:], a[:])
	}
	binary.BigEndian.PutUint32(m[24:], giaddr)
	copy(m[28:], client[:])
	copy(m[236:], magic)
	for _, o := range opts {
		m = append(m, o...)
	}
	return append(m, 255)
}

func dhcpType(t byte) []byte { return []byte{53, 1, t} }

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

// dhcp6 builds a DHCPv6 message with the given type and a server identifier
// option when serverID is set.
func dhcp6(typ byte, serverID bool) []byte {
	m := []byte{typ, 1, 2, 3}
	if serverID {
		m = append(m, 0, 2, 0, 4, 0, 3, 0, 1)
	}
	return m
}

// routerAdvert is a router advertisement from the link-local router; opt is
// the source link-layer address option, omitted when nil.
func routerAdvert(opt *pkt.MAC) []byte {
	icmp := make([]byte, 16, 24)
	icmp[0] = 134
	icmp[6], icmp[7] = 0x07, 0x08 // router lifetime
	if opt != nil {
		icmp = append(icmp, 1, 1)
		icmp = append(icmp, opt[:]...)
	}
	return pkt.EthFrame(pkt.AllNodesMAC, macServer, pkt.EtherIPv6, icmpv6(routerLL, pkt.AllNodes, 255, icmp))
}

func TestHostLANService(t *testing.T) {
	server4 := addr4A
	offer := func(client pkt.MAC, typ byte) []byte {
		return udpEth(pkt.BroadcastMAC, macServer, ap(server4, 67), ap(netip.IPv4Unspecified(), 68), bootp(2, 1, netip.Addr{}, addr4B, client, 0, dhcpType(typ)))
	}
	reply6 := func(typ byte, sid bool, sport, dport uint16) []byte {
		return udpEth(macHost, macServer, ap(routerLL, sport), ap(hostLL, dport), dhcp6(typ, sid))
	}
	tagged := func(frame []byte) []byte { // one 802.1Q tag after the MAC addresses
		b := append(append([]byte{}, frame[:12]...), 0x81, 0x00, 0, 7)
		return append(b, frame[12:]...)
	}
	badSrc := func(src pkt.MAC, frame []byte) []byte {
		b := append([]byte{}, frame...)
		copy(b[6:], src[:])
		return b
	}
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"neighbor advertisement", pkt.UnsolicitedNA(macHost, addr6A), true},
		{"neighbor solicitation", pkt.NeighborQuery(macHost, hostLL, addr6B), true},
		{"duplicate address probe", pkt.NeighborQuery(macHost, netip.IPv6Unspecified(), addr6B), true},
		{"ARP", pkt.GratuitousARP(macHost, addr4A), false},
		{"neighbor advertisement from a group MAC", badSrc(pkt.AllNodesMAC, pkt.UnsolicitedNA(macHost, addr6A)), false},
		{"neighbor advertisement from the zero MAC", badSrc(pkt.MAC{}, pkt.UnsolicitedNA(macHost, addr6A)), false},
		{"tagged neighbor advertisement", tagged(pkt.UnsolicitedNA(macHost, addr6A)), false},
		{"router advertisement", routerAdvert(&macServer), true},
		{"router advertisement without options", routerAdvert(nil), true},
		{"router advertisement naming another MAC", routerAdvert(&macHost), false},
		{"DHCPv4 offer", offer(macHost, 2), true},
		{"DHCPv4 ack", offer(macHost, 5), true},
		{"DHCPv4 nak", offer(macHost, 6), true},
		{"DHCPv4 discover", offer(macHost, 1), false},
		{"DHCPv4 offer for a group MAC", offer(pkt.BroadcastMAC, 2), false},
		{"DHCPv4 offer for the zero MAC", offer(pkt.MAC{}, 2), false},
		{"DHCPv4 offer for another client", udpEth(macServer, macServer, ap(server4, 67), ap(addr4B, 68), bootp(2, 1, netip.Addr{}, addr4B, macHost, 0, dhcpType(2))), false},
		{"DHCPv4 client port", udpEth(pkt.BroadcastMAC, macServer, ap(server4, 68), ap(netip.IPv4Unspecified(), 68), bootp(2, 1, netip.Addr{}, addr4B, macHost, 0, dhcpType(2))), false},
		{"DHCPv4 body too short", udpEth(pkt.BroadcastMAC, macServer, ap(server4, 67), ap(netip.IPv4Unspecified(), 68), make([]byte, 20)), false},
		{"DHCPv6 advertise", reply6(2, true, 547, 546), true},
		{"DHCPv6 reply", reply6(7, true, 547, 546), true},
		{"DHCPv6 reply without server ID", reply6(7, false, 547, 546), false},
		{"DHCPv6 solicit", reply6(1, true, 547, 546), false},
		{"DHCPv6 relay reply", reply6(13, true, 547, 546), false},
		{"DHCPv6 client ports", reply6(7, true, 546, 547), false},
		{"unrelated UDP", udpEth(macHost, macServer, ap(addr4A, 5353), ap(addr4B, 5353), make([]byte, 20)), false},
		{"truncated Ethernet", make([]byte, 10), false},
	} {
		f, ok := pkt.ParseFrame(c.frame)
		if !ok {
			if c.want {
				t.Errorf("%s: frame does not parse", c.name)
			}
			continue
		}
		if got := pkt.HostLANService(c.frame, f); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// request runs LANServiceRequest on a frame that must parse.
func request(t *testing.T, frame []byte) (netip.Addr, bool, bool) {
	t.Helper()
	return pkt.LANServiceRequest(frame, parse(t, frame))
}

func TestLANServiceRequestNeighbor(t *testing.T) {
	multicast := pkt.NeighborQuery(macServer, hostLL, addr6A)
	// A unicast solicitation addressed to the target itself.
	unicast := pkt.EthFrame(macHost, macServer, pkt.EtherIPv6, func() []byte {
		icmp := make([]byte, 24)
		icmp[0] = 135
		t6 := addr6A.As16()
		copy(icmp[8:], t6[:])
		return icmpv6(hostLL, addr6A, 255, icmp)
	}())
	// The same solicitation to a group other than the target's own.
	wrongGroup := pkt.NeighborQuery(macServer, hostLL, addr6B)
	copy(wrongGroup[:6], multicast[:6])
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"solicited-node multicast", multicast, true},
		{"unicast to the target", unicast, true},
		{"group of another target", wrongGroup, false},
		{"duplicate address probe", pkt.NeighborQuery(macServer, netip.IPv6Unspecified(), addr6A), false},
		{"advertisement", pkt.UnsolicitedNA(macServer, addr6A), false},
		{"ARP request", pkt.NeighborQuery(macServer, addr4B, addr4A), false},
	} {
		address, renewal, ok := request(t, c.frame)
		if ok != c.want || renewal || (ok && address != addr6A) {
			t.Errorf("%s: got %v renewal=%v ok=%v, want ok=%v for %s", c.name, address, renewal, ok, c.want, addr6A)
		}
	}
}

func TestLANServiceRequestDHCPv4(t *testing.T) {
	server := addr4A
	renew := func(opts ...[]byte) []byte {
		return udpEth(macHost, macServer, ap(addr4B, 68), ap(server, 67), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, append([][]byte{dhcpType(3)}, opts...)...))
	}
	requested := []byte{50, 4, 192, 0, 2, 99}
	serverID := []byte{54, 4, 192, 0, 2, 10}
	other := func(src netip.Addr, mutate func(b []byte)) []byte {
		body := bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, dhcpType(3))
		mutate(body)
		return udpEth(macHost, macServer, ap(src, 68), ap(server, 67), body)
	}
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"renewing request", renew(), true},
		{"renewing request with an unrelated option", renew([]byte{12, 2, 'a', 'b'}), true},
		{"selecting request names a server", renew(serverID), false},
		{"init-reboot request names an address", renew(requested), false},
		{"discover", udpEth(macHost, macServer, ap(addr4B, 68), ap(server, 67), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, dhcpType(1))), false},
		{"release", udpEth(macHost, macServer, ap(addr4B, 68), ap(server, 67), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, dhcpType(7))), false},
		{"no message type", udpEth(macHost, macServer, ap(addr4B, 68), ap(server, 67), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0)), false},
		{"broadcast rebinding", udpEth(pkt.BroadcastMAC, macServer, ap(addr4B, 68), ap(server, 67), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, dhcpType(3))), false},
		{"ciaddr is not the source", other(netip.MustParseAddr("198.51.100.99"), func([]byte) {}), false},
		{"chaddr is not the sender", other(addr4B, func(b []byte) { b[28] ^= 1 }), false},
		{"relayed", other(addr4B, func(b []byte) { b[24] = 1 }), false},
		{"reply opcode", other(addr4B, func(b []byte) { b[0] = 2 }), false},
		{"bad magic", other(addr4B, func(b []byte) { b[236] = 0 }), false},
		{"wrong ports", udpEth(macHost, macServer, ap(addr4B, 67), ap(server, 68), bootp(1, 7, addr4B, netip.Addr{}, macServer, 0, dhcpType(3))), false},
		{"unspecified source", udpEth(macHost, macServer, ap(netip.IPv4Unspecified(), 68), ap(server, 67), bootp(1, 7, netip.Addr{}, netip.Addr{}, macServer, 0, dhcpType(3))), false},
		{"short body", udpEth(macHost, macServer, ap(addr4B, 68), ap(server, 67), make([]byte, 100)), false},
	} {
		address, renewal, ok := request(t, c.frame)
		if ok != c.want {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.want)
			continue
		}
		if ok && (address != server || !renewal) {
			t.Errorf("%s: got %v renewal=%v, want the server address as a renewal", c.name, address, renewal)
		}
	}
}

func TestLANServiceRequestDHCPv6(t *testing.T) {
	msg := func(typ byte, sid bool, sport, dport uint16) []byte {
		return udpEth(macHost, macServer, ap(hostLL, sport), ap(routerLL, dport), dhcp6(typ, sid))
	}
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"renew", msg(5, true, 546, 547), true},
		{"renew without server ID", msg(5, false, 546, 547), false},
		{"solicit", msg(1, true, 546, 547), false},
		{"request", msg(3, true, 546, 547), false},
		{"reply direction", msg(5, true, 547, 546), false},
		{"multicast destination MAC", udpEth(pkt.AllNodesMAC, macServer, ap(hostLL, 546), ap(routerLL, 547), dhcp6(5, true)), false},
	} {
		address, renewal, ok := request(t, c.frame)
		if ok != c.want {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.want)
			continue
		}
		if ok && (address != routerLL || !renewal) {
			t.Errorf("%s: got %v renewal=%v, want the server address as a renewal", c.name, address, renewal)
		}
	}
}

func TestLANServiceRequestRefusals(t *testing.T) {
	good := pkt.NeighborQuery(macServer, hostLL, addr6A)
	tagged := append(append(append([]byte{}, good[:12]...), 0x81, 0, 0, 7), good[12:]...)
	zeroSrc := append([]byte{}, good...)
	copy(zeroSrc[6:], make([]byte, 6))
	groupSrc := append([]byte{}, good...)
	copy(groupSrc[6:], pkt.BroadcastMAC[:])
	for name, frame := range map[string][]byte{"tagged": tagged, "zero source MAC": zeroSrc, "group source MAC": groupSrc} {
		if address, renewal, ok := request(t, frame); ok || renewal || address.IsValid() {
			t.Errorf("%s: got %v %v %v, want a refusal with no address", name, address, renewal, ok)
		}
	}
}

func ExampleLANServiceRequest() {
	// A client renews its lease with a unicast request to the server.
	client := pkt.MAC{0x02, 0, 0, 0, 0, 0x0a}
	gateway := pkt.MAC{0x02, 0, 0, 0, 0, 0x0b}
	server := netip.MustParseAddr("192.0.2.1")
	self := netip.MustParseAddr("192.0.2.77")
	body := make([]byte, 240, 244)
	body[0], body[1], body[2] = 1, 1, 6
	copy(body[12:], self.AsSlice())
	copy(body[28:], client[:])
	copy(body[236:], []byte{99, 130, 83, 99})
	body = append(body, 53, 1, pkt.DHCPRequest, 255)
	frame := pkt.UDP4Frame(gateway, client, self, server, 68, 67, body)
	address, renewal, ok := pkt.LANServiceRequest(frame, mustFrame(frame))
	fmt.Println(address, renewal, ok)
	// Output: 192.0.2.1 true true
}

func mustFrame(b []byte) pkt.Frame {
	f, _ := pkt.ParseFrame(b)
	return f
}

func ExampleHostLANService() {
	// An unsolicited neighbor advertisement is a service message a local
	// interface may originate.
	frame := pkt.UnsolicitedNA(pkt.MAC{0x02, 0, 0, 0, 0, 0x0a}, netip.MustParseAddr("2001:db8::10"))
	fmt.Println(pkt.HostLANService(frame, mustFrame(frame)))
	// A frame that is not DHCP or neighbor discovery is not.
	other := pkt.UDP4Frame(pkt.BroadcastMAC, pkt.MAC{0x02, 0, 0, 0, 0, 0x0a}, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("255.255.255.255"), 5353, 5353, nil)
	fmt.Println(pkt.HostLANService(other, mustFrame(other)))
	// Output:
	// true
	// false
}
