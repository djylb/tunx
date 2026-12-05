package netstack

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func fullAddress(addr netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv6.ProtocolNumber
	if addr.Addr().Is4() {
		proto = ipv4.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC: nicID, Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()), Port: addr.Port(),
	}, proto
}

func validAddress(addr netip.AddrPort) bool {
	return addr.IsValid() && addr.Addr().Zone() == "" && !addr.Addr().Is4In6()
}

// DialContext opens a connection in the stack. Networks are tcp, tcp4,
// tcp6, udp, udp4 and udp6. Use a numeric IP address and port.
func (s *Stack) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	endpoint, parseErr := netip.ParseAddrPort(addr)
	if parseErr != nil || !validAddress(endpoint) {
		return nil, fmt.Errorf("netstack: invalid destination %q", addr)
	}
	switch network {
	case "tcp", "udp", "tcp4", "udp4", "tcp6", "udp6":
	default:
		return nil, fmt.Errorf("netstack: unsupported network %q", network)
	}
	if len(network) == 4 && endpoint.Addr().Is4() != (network[3] == '4') {
		return nil, fmt.Errorf("netstack: address family does not match %s", network)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	full, proto := fullAddress(endpoint)
	if network[:3] == "udp" {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.isClosed() {
			return nil, net.ErrClosed
		}
		c, err := gonet.DialUDP(s.ip, nil, &full, proto)
		if err != nil {
			return nil, err
		}
		return c, nil
	}

	s.mu.Lock()
	if s.isClosed() {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	dialCtx, cancel := context.WithCancel(ctx)
	s.cancelDials[dialCtx.Done()] = cancel
	s.dials.Add(1)
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.cancelDials, dialCtx.Done())
		s.mu.Unlock()
		s.dials.Done()
	}()
	c, err := gonet.DialContextTCP(dialCtx, s.ip, full, proto)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// ListenTCP listens for TCP connections on an address in the stack.
func (s *Stack) ListenTCP(addr netip.AddrPort) (net.Listener, error) {
	if !validAddress(addr) {
		return nil, fmt.Errorf("netstack: invalid listen address %s", addr)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.isClosed() {
		return nil, net.ErrClosed
	}
	full, proto := fullAddress(addr)
	l, err := gonet.ListenTCP(s.ip, full, proto)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// ListenUDP listens for UDP datagrams on an address in the stack.
func (s *Stack) ListenUDP(addr netip.AddrPort) (net.PacketConn, error) {
	if !validAddress(addr) {
		return nil, fmt.Errorf("netstack: invalid listen address %s", addr)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.isClosed() {
		return nil, net.ErrClosed
	}
	full, proto := fullAddress(addr)
	c, err := gonet.DialUDP(s.ip, &full, nil, proto)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Stack) forwardTCP(onTCP func(Flow, net.Conn) bool) {
	forwarder := tcp.NewForwarder(s.ip, 0, math.MaxInt, func(req *tcp.ForwarderRequest) {
		if s.isClosed() {
			req.Complete(false)
			return
		}
		flow := flowOf(req.ID())
		queue := new(waiter.Queue)
		ep, err := req.CreateEndpoint(queue)
		req.Complete(err != nil)
		if err != nil {
			return
		}
		conn := gonet.NewTCPConn(queue, ep)
		if s.isClosed() || !onTCP(flow, conn) {
			ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true})
			_ = conn.Close()
		}
	})
	s.ip.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
}

func (s *Stack) forwardUDP(onUDP func(Flow, net.Conn) bool) {
	forwarder := udp.NewForwarder(s.ip, func(req *udp.ForwarderRequest) bool {
		if s.isClosed() {
			return false
		}
		queue := new(waiter.Queue)
		ep, err := req.CreateEndpoint(queue)
		if err != nil {
			return false
		}
		flow, conn := flowOf(req.ID()), gonet.NewUDPConn(queue, ep)
		go func() {
			if s.isClosed() || !onUDP(flow, conn) {
				_ = conn.Close()
			}
		}()
		return true
	})
	s.ip.SetTransportProtocolHandler(udp.ProtocolNumber, forwarder.HandlePacket)
}

func flowOf(id stack.TransportEndpointID) Flow {
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return Flow{Src: netip.AddrPortFrom(src, id.RemotePort), Dst: netip.AddrPortFrom(dst, id.LocalPort)}
}
