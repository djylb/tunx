package tunx

import (
	"io"
	"net"
	"net/netip"
)

// HostOutput reads frames the kernel transmits on one explicitly selected LAN.
// Owns verifies the live interface identity and source of a candidate frame.
// Forwarded packets and traffic read from an attachment's ordinary LAN port do
// not establish that the host itself sent a control message.
type HostOutput interface {
	io.ReadCloser
	Index() int
	MAC() net.HardwareAddr
	Check() error
	// Router verifies an independent router's neighbor entry on this interface.
	Router(mac [6]byte, ip netip.Addr) bool
	Owns(mac [6]byte, ip netip.Addr) bool
}

// HostOutputAttacher can observe the host's own LAN services independently
// of the LAN receive path. Opening without an explicit LAN must fail.
type HostOutputAttacher interface {
	OpenHostOutput() (HostOutput, error)
}
