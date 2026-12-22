// Package netstack provides a userspace IP device and transport endpoints.
package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nicID = 1

// ErrInvalid indicates invalid stack configuration.
var ErrInvalid = errors.New("netstack: invalid configuration")

// Config configures a stack. The zero value uses MTU 1500, the real clock,
// and an outbound queue of 256 packets.
type Config struct {
	Clock timeshim.Clock
	// OnTCP receives the opening SYN before any SYN-ACK. Decide before
	// returning. Returning without a decision silently drops the request.
	OnTCP func(*TCPRequest)
	// OnUDP receives the first datagram and its connected socket. Return
	// true to keep the socket, false to close it.
	OnUDP func(*UDPRequest) bool
	// MaxPendingTCP bounds unanswered requests including handshakes in
	// progress. Zero uses 1024. A negative value removes the limit.
	// Excess SYNs are silently dropped and counted in Stats.
	MaxPendingTCP int
	// TCPRequestTimeout bounds the time from the first SYN to the decision.
	// Zero uses 30 seconds. A negative value disables the decision timeout.
	// Retransmissions do not extend this interval. Accept starts a separate
	// TCP handshake with its own retransmission timeout.
	TCPRequestTimeout time.Duration
	Addrs             []netip.Prefix
	MTU               int
	// QueueSize sets the number of packets held for Read. A full queue drops
	// packets. Zero uses the default.
	QueueSize int
}

// Flow identifies the peer and local destination of an inbound flow.
type Flow struct{ Src, Dst netip.AddrPort }

// Stack is a userspace IP device. Write injects packets and Read retrieves
// outbound packets. Create a stack with New.
type Stack struct {
	ip          *stack.Stack
	tcp         *tcpForwarder
	clock       timeshim.Clock
	link        *channel.Endpoint
	done        chan struct{}
	cancelDials map[<-chan struct{}]context.CancelFunc
	dials       sync.WaitGroup
	mu          sync.RWMutex
	closeOnce   sync.Once
	mtu         int
}

var _ tunx.Device = (*Stack)(nil)

// Supported reports whether this build provides the userspace stack.
func Supported() (ok bool, why string) { return true, "" }

// New creates a stack without opening host interfaces or sockets.
//
// OnTCP and OnUDP handle injected flows to any destination without a
// matching listener. Inject only the packets to be handled. Callbacks run
// concurrently on their own goroutines. Close does not wait for callbacks.
func New(c Config) (*Stack, error) {
	if c.MaxPendingTCP < 0 {
		c.MaxPendingTCP = math.MaxInt
	}
	if c.MaxPendingTCP == 0 {
		c.MaxPendingTCP = 1024
	}
	if c.TCPRequestTimeout == 0 {
		c.TCPRequestTimeout = 30 * time.Second
	}
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.QueueSize == 0 {
		c.QueueSize = 256
	}
	if c.MTU < 68 || c.MTU > math.MaxUint16 || c.QueueSize < 0 {
		return nil, fmt.Errorf("%w: MTU or queue size", ErrInvalid)
	}
	for _, prefix := range c.Addrs {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || (prefix.Addr().Is6() && c.MTU < 1280) {
			return nil, fmt.Errorf("%w: address %s or MTU", ErrInvalid, prefix)
		}
	}
	clock := timeshim.Or(c.Clock)
	s := &Stack{
		clock:       clock,
		done:        make(chan struct{}),
		cancelDials: make(map[<-chan struct{}]context.CancelFunc),
		link:        channel.New(c.QueueSize, uint32(c.MTU), ""),
		ip: stack.New(stack.Options{
			Clock:            stackClock{Clock: clock, epoch: clock.Now()},
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{
				tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6,
			},
			HandleLocal: c.OnTCP == nil && c.OnUDP == nil,
		}),
		mtu: c.MTU,
	}
	if err := s.configure(c); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Stack) configure(c Config) error {
	if err := s.ip.CreateNIC(nicID, s.link); err != nil {
		return fmt.Errorf("netstack: create interface: %s", err)
	}
	for _, prefix := range c.Addrs {
		addr, proto := fullAddress(netip.AddrPortFrom(prefix.Addr(), 0))
		p := tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: netip.PrefixFrom(addr.Addr, prefix.Bits()),
		}
		if err := s.ip.AddProtocolAddress(nicID, p, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("%w: address %s: %s", ErrInvalid, prefix, err)
		}
	}
	s.ip.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	if c.OnTCP == nil && c.OnUDP == nil {
		return nil
	}
	if err := s.ip.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("netstack: receive foreign destinations: %s", err)
	}
	if err := s.ip.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("netstack: send from foreign destinations: %s", err)
	}
	if c.OnTCP != nil {
		s.forwardTCP(c)
	}
	if c.OnUDP != nil {
		s.forwardUDP(c.OnUDP)
	}
	return nil
}

// MTU returns the configured IP MTU.
func (s *Stack) MTU() int { return s.mtu }

// Layer returns tunx.L3.
func (*Stack) Layer() tunx.Layer { return tunx.L3 }

// MAC returns nil.
func (*Stack) MAC() net.HardwareAddr { return nil }

// Read waits for an outbound IP packet. A short buffer discards the packet
// and returns io.ErrShortBuffer.
func (s *Stack) Read(b []byte) (int, error) {
	p := s.link.ReadContext(context.Background())
	if p == nil {
		return 0, net.ErrClosed
	}
	defer p.DecRef()
	if p.Size() > len(b) {
		return 0, io.ErrShortBuffer
	}
	n := 0
	for _, view := range p.AsSlices() {
		n += copy(b[n:], view)
	}
	return n, nil
}

// Write injects one IPv4 or IPv6 packet. The caller may reuse b on return.
func (s *Stack) Write(b []byte) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.isClosed() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, io.ErrShortBuffer
	}
	var proto tcpip.NetworkProtocolNumber
	switch b[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return 0, errors.New("netstack: invalid IP version")
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	s.link.InjectInbound(proto, p)
	return len(b), nil
}

// Close releases the stack and wakes blocked packet reads. It is idempotent.
func (s *Stack) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		close(s.done)
		for _, cancel := range s.cancelDials {
			cancel()
		}
		s.mu.Unlock()

		s.link.Close()
		s.dials.Wait()
		_ = s.ip.RemoveNIC(nicID)
		if s.tcp != nil {
			s.tcp.close()
		}
		s.ip.Destroy()
	})
	return nil
}

func (s *Stack) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}
