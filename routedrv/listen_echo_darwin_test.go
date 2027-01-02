package routedrv

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// answerFrom returns each packet from the address that it came to, like QUIC
// does on an unspecified address: for IPv4 without the interface, as macOS
// would choose the source by that.
func answerFrom(t *testing.T, c *net.UDPConn) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	err = socketOption(raw, func(fd uintptr) error {
		if c.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
		}
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf, oob := make([]byte, 64), make([]byte, 128)
		for {
			n, on, _, peer, e := c.ReadMsgUDPAddrPort(buf, oob)
			if e != nil {
				return
			}
			messages, _ := unix.ParseSocketControlMessage(oob[:on])
			for _, m := range messages {
				var source []byte
				switch {
				case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO:
					source = (&ipv4.ControlMessage{Src: m.Data[8:12]}).Marshal()
				case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO:
					to := netip.AddrFrom16([16]byte(m.Data)).Unmap()
					if to.Is4() {
						source = (&ipv4.ControlMessage{Src: to.AsSlice()}).Marshal()
					} else {
						source = (&ipv6.ControlMessage{Src: to.AsSlice(), IfIndex: int(endian.Uint32(m.Data[16:]))}).Marshal()
					}
				}
				_, _, _ = c.WriteMsgUDPAddrPort(buf[:n], source, peer)
			}
		}
	}()
}
