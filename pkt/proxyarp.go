package pkt

import "net/netip"

// NeighborAnswer is the answer to an ARP request or NS b for an owned
// address, from self; nil when none is due.
func NeighborAnswer(b []byte, self MAC, owns func(netip.Addr) bool) []byte {
	n, ok := ParseNeighbor(b)
	if !ok {
		return nil
	}
	return n.Answer(self, owns)
}

// Answer constructs a reply from the already validated neighbor request.
func (n Neighbor) Answer(self MAC, owns func(netip.Addr) bool) []byte {
	if n.Reply || n.Source == self || !owns(n.Target) {
		return nil
	}
	if n.Target.Is4() {
		if n.Sender == n.Target {
			return nil
		} // gratuitous ARP
		return EthFrame(n.Source, self, EtherARP, ARPPacket(2, self, n.Target, n.Source, n.Sender))
	}
	if n.Sender.IsUnspecified() {
		return NeighborAdvert(self, AllNodesMAC, n.Target, AllNodes, n.Target, 0)
	}
	return NeighborAdvert(self, n.Source, n.Target, n.Sender, n.Target, 0x40)
}
