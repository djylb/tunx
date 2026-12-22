package netstack

import (
	"context"
	"fmt"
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
		NIC: nicID, Addr: addr.Addr(), Port: addr.Port(),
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
		c, err := s.openUDP(full, proto, true)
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
	q := new(waiter.Queue)
	ep, err := s.ip.NewEndpoint(tcp.ProtocolNumber, proto, q)
	if err != nil {
		return nil, fmt.Errorf("netstack: TCP endpoint: %s", err)
	}
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	q.EventRegister(&entry)
	defer q.EventUnregister(&entry)
	err = ep.Connect(full)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-dialCtx.Done():
			ep.Close()
			return nil, dialCtx.Err()
		case <-ready:
			err = ep.LastError()
		}
	}
	if err != nil {
		ep.Close()
		return nil, &net.OpError{Op: "connect", Net: "tcp", Addr: net.TCPAddrFromAddrPort(endpoint), Err: fmt.Errorf("%s", err)}
	}
	return s.tcpConn(q, ep), nil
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
	q := new(waiter.Queue)
	ep, err := s.ip.NewEndpoint(tcp.ProtocolNumber, proto, q)
	if err != nil {
		return nil, fmt.Errorf("netstack: TCP endpoint: %s", err)
	}
	if err = ep.Bind(full); err == nil {
		err = ep.Listen(4096)
	}
	if err != nil {
		ep.Close()
		return nil, fmt.Errorf("netstack: listen TCP: %s", err)
	}
	return &tcpListener{TCPListener: gonet.NewTCPListener(s.ip, q, ep), stack: s, q: q, ep: ep}, nil
}

type tcpListener struct {
	*gonet.TCPListener
	stack *Stack
	q     *waiter.Queue
	ep    tcpip.Endpoint
}

func (l *tcpListener) Accept() (net.Conn, error) {
	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr)
	l.q.EventRegister(&entry)
	defer l.q.EventUnregister(&entry)
	for {
		ep, q, err := l.ep.Accept(nil)
		if err == nil {
			return l.stack.tcpConn(q, ep), nil
		}
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			return nil, fmt.Errorf("netstack: accept: %s", err)
		}
		select {
		case <-ready:
		case <-l.stack.done:
			return nil, net.ErrClosed
		}
	}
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
	c, err := s.openUDP(full, proto, false)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Stack) openUDP(addr tcpip.FullAddress, proto tcpip.NetworkProtocolNumber, connect bool) (*udpConn, error) {
	q := new(waiter.Queue)
	ep, err := s.ip.NewEndpoint(udp.ProtocolNumber, proto, q)
	if err != nil {
		return nil, fmt.Errorf("netstack: UDP endpoint: %s", err)
	}
	if connect {
		err = ep.Connect(addr)
	} else {
		err = ep.Bind(addr)
	}
	if err != nil {
		ep.Close()
		return nil, fmt.Errorf("netstack: open UDP: %s", err)
	}
	return s.udpConn(q, ep), nil
}

// UDPRequest describes a new UDP flow. Packet is an independent copy of
// the opening IP packet. Conn has the datagram queued and writes from Dst
// to Src. The owner must close it, including on idle expiry.
type UDPRequest struct {
	Conn   net.Conn
	Flow   Flow
	Packet []byte
}

func (s *Stack) forwardUDP(onUDP func(*UDPRequest) bool) {
	s.ip.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, p *stack.PacketBuffer) bool {
		q := new(waiter.Queue)
		ep, err := udp.NewForwarderRequest(s.ip, id, p).CreateEndpoint(q)
		if err != nil {
			return false
		}
		r := &UDPRequest{Flow: flowOf(id), Packet: packetBytes(p), Conn: s.udpConn(q, ep)}
		go func() {
			if s.isClosed() || !onUDP(r) {
				_ = r.Conn.Close()
			}
		}()
		return true
	})
}

func packetBytes(p *stack.PacketBuffer) []byte {
	b := make([]byte, 0, p.Size())
	for _, v := range p.AsSlices() {
		b = append(b, v...)
	}
	return b
}

func flowOf(id stack.TransportEndpointID) Flow {
	return Flow{Src: id.Remote, Dst: id.Local}
}
