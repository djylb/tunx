package pkt

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// DHCP message types (option 53).
const (
	DHCPDiscover = 1
	DHCPOffer    = 2
	DHCPRequest  = 3
	DHCPAck      = 5
	DHCPNak      = 6
	DHCPDecline  = 4
	DHCPRelease  = 7
)

var dhcpMagic = [4]byte{99, 130, 83, 99}

// DHCPRequestFields contains the BOOTREQUEST fields and options a DHCPv4
// client sends. An invalid address omits the corresponding field or option.
type DHCPRequestFields struct {
	ClientIP  netip.Addr
	Requested netip.Addr
	Server    netip.Addr
	XID       uint32
	MAC       MAC
	ClientID  MAC // Option 61 identity. Zero uses MAC.
	Type      byte
}

// EncodeDHCPRequest builds the BOOTREQUEST payload for the DHCP message type
// in r. Any addresses supplied must be IPv4.
func EncodeDHCPRequest(r DHCPRequestFields) []byte {
	m := make([]byte, 240, 300)
	m[0], m[1], m[2] = 1, 1, 6 // BOOTREQUEST, Ethernet
	binary.BigEndian.PutUint32(m[4:8], r.XID)
	if r.ClientIP.IsValid() {
		a := r.ClientIP.As4()
		copy(m[12:16], a[:])
	}
	copy(m[28:34], r.MAC[:])
	copy(m[236:240], dhcpMagic[:])
	m = append(m, 53, 1, r.Type)
	m = append(m, 61, 7, 1)
	if r.ClientID == (MAC{}) {
		r.ClientID = r.MAC
	}
	m = append(m, r.ClientID[:]...)
	m = append(m, 55, 6, 1, 3, 6, 51, 58, 59)
	if r.Requested.IsValid() {
		a := r.Requested.As4()
		m = append(m, 50, 4, a[0], a[1], a[2], a[3])
	}
	if r.Server.IsValid() {
		a := r.Server.As4()
		m = append(m, 54, 4, a[0], a[1], a[2], a[3])
	}
	m = append(m, 255)
	for len(m) < 300 {
		m = append(m, 0)
	}
	return m
}

// DHCPReply contains the address and options carried by a BOOTREPLY.
// PrefixBits is -1 if the subnet mask is absent or malformed. A duration
// of zero means the corresponding option is absent or zero.
type DHCPReply struct {
	Address    netip.Addr
	Server     netip.Addr
	Router     netip.Addr
	DNS        []netip.Addr
	Lifetime   time.Duration
	T1, T2     time.Duration
	PrefixBits int
	XID        uint32
	Type       byte
}

// ParseDHCPReply decodes a BOOTREPLY for the given client MAC.
func ParseDHCPReply(b []byte, m MAC) (DHCPReply, bool) {
	r := DHCPReply{PrefixBits: -1}
	if len(b) < 240 || b[0] != 2 || b[1] != 1 || b[2] != 6 || [6]byte(b[28:34]) != m || [4]byte(b[236:240]) != dhcpMagic {
		return r, false
	}
	r.XID = binary.BigEndian.Uint32(b[4:8])
	r.Address = netip.AddrFrom4([4]byte(b[16:20]))
	o := b[240:]
	for len(o) > 0 {
		code := o[0]
		if code == 255 {
			break
		}
		if code == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return r, false
		}
		v := o[2 : 2+int(o[1])]
		switch {
		case code == 53 && len(v) == 1:
			r.Type = v[0]
		case code == 54 && len(v) == 4:
			r.Server = netip.AddrFrom4([4]byte(v))
		case code == 1 && len(v) == 4:
			r.PrefixBits = maskBits(v)
		case code == 3 && len(v) >= 4:
			r.Router = netip.AddrFrom4([4]byte(v[:4]))
		case code == 6:
			for i := 0; i+4 <= len(v); i += 4 {
				r.DNS = append(r.DNS, netip.AddrFrom4([4]byte(v[i:i+4])))
			}
		case code == 51 && len(v) == 4:
			r.Lifetime = dhcpDuration(v)
		case code == 58 && len(v) == 4:
			r.T1 = dhcpDuration(v)
		case code == 59 && len(v) == 4:
			r.T2 = dhcpDuration(v)
		}
		o = o[2+len(v):]
	}
	// A DHCPINFORM ACK may have no assigned address.
	return r, r.Type != 0 && (r.Type != DHCPOffer || !r.Address.IsUnspecified())
}

func dhcpDuration(b []byte) time.Duration {
	return time.Duration(binary.BigEndian.Uint32(b)) * time.Second
}

// maskBits is the prefix length of a contiguous IPv4 mask; -1 otherwise.
func maskBits(v []byte) int {
	x := binary.BigEndian.Uint32(v)
	n := 0
	for x&0x80000000 != 0 {
		n++
		x <<= 1
	}
	if x != 0 {
		return -1
	}
	return n
}
