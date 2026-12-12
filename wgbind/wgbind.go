// Package wgbind is a WireGuard conn.Bind on one explicit local address.
//
// The socket comes from an injected listen function, so the caller decides
// how it is created (namespace, interface binding, socket options). Every
// packet leaves from that one socket, also after a peer roams; the bind
// never picks a source address per packet.
package wgbind

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// ErrAddress reports a local address the bind cannot use (not a specific
// unicast address) or a socket bound elsewhere than requested.
var ErrAddress = errors.New("wgbind: invalid local address")

// ListenFunc opens a UDP socket; network is "udp4" or "udp6" and address
// is host:port, port 0 for any. It carries its own context.
// On Linux, exposing syscall.Conn opts into direct batch I/O on the UDP
// descriptor. Wrappers that need ReadFrom and WriteTo must hide it.
type ListenFunc func(network, address string) (net.PacketConn, error)

// Bind is a conn.Bind over one socket on a fixed local address.
type Bind struct {
	listen  ListenFunc
	local   netip.Addr
	mu      sync.RWMutex
	socket  socket
	busy    bool // an Open is listening
	abort   bool // Close ran during that Open
	closing bool
}

var _ conn.Bind = (*Bind)(nil)

// New returns a bind that opens its sockets on local with listen. local must be a specific unicast address (not
// unspecified, multicast or IPv4-mapped).
func New(listen ListenFunc, local netip.Addr) (*Bind, error) {
	if listen == nil || !local.IsValid() || local.IsUnspecified() || local.IsMulticast() || local.Is4In6() {
		return nil, ErrAddress
	}
	return &Bind{listen: listen, local: local}, nil
}

// Open listens on the local address at port (0: any) and returns the
// receive function and the bound port.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.socket != nil || b.busy || b.closing {
		b.mu.Unlock()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.busy, b.abort = true, false
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.busy = false
		b.mu.Unlock()
	}()
	network := "udp4"
	if b.local.Is6() {
		network = "udp6"
	}
	s, err := b.listen(network, netip.AddrPortFrom(b.local, port).String())
	if err != nil {
		return nil, 0, err
	}
	ap, err := netip.ParseAddrPort(s.LocalAddr().String())
	if err != nil || ap.Addr() != b.local || port != 0 && ap.Port() != port {
		_ = s.Close()
		return nil, 0, ErrAddress
	}
	sock := newSocket(packetSocket{PacketConn: s, local: b.local})
	owned := false // set once b.socket owns sock; Close then runs via b.Close
	defer func() {
		if !owned {
			_ = sock.Close()
		}
	}()
	b.mu.Lock()
	if !b.abort {
		b.socket, owned = sock, true
	}
	b.mu.Unlock()
	if !owned {
		return nil, 0, net.ErrClosed
	}
	return []conn.ReceiveFunc{sock.receive}, ap.Port(), nil
}

// Each Open owns its I/O state. A stale receive function or an in-flight
// send must never follow a Close and reopen onto the next socket.
type socket interface {
	io.Closer
	receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error)
	send(bufs [][]byte, dst netip.AddrPort) error
	batchSize() int
}

type packetSocket struct {
	net.PacketConn
	local netip.Addr
}

func (packetSocket) batchSize() int { return 1 }

func (s packetSocket) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		n, from, err := s.ReadFrom(packets[0])
		if err != nil {
			return 0, err
		}
		if dst, err := netip.ParseAddrPort(from.String()); err == nil {
			sizes[0], eps[0] = n, &Endpoint{src: s.local, dst: dst}
			return 1, nil
		}
	}
}

// Close closes the socket; an Open in progress fails with net.ErrClosed.
func (b *Bind) Close() error {
	b.mu.Lock()
	s := b.socket
	b.socket = nil
	if s != nil {
		b.closing = true
	}
	if b.busy {
		b.abort = true
	}
	b.mu.Unlock()
	if s == nil {
		return nil
	}
	err := s.Close()
	b.mu.Lock()
	b.closing = false
	b.mu.Unlock()
	return err
}

// Send writes bufs to ep, an endpoint of this bind.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*Endpoint)
	if !ok || e == nil || !e.dst.IsValid() {
		return conn.ErrWrongEndpointType
	}
	b.mu.RLock()
	s := b.socket
	b.mu.RUnlock()
	if s == nil {
		return net.ErrClosed
	}
	return s.send(bufs, e.dst)
}

func (s packetSocket) send(bufs [][]byte, dst netip.AddrPort) error {
	to := net.UDPAddrFromAddrPort(dst)
	for _, buf := range bufs {
		n, err := s.WriteTo(buf, to)
		if err != nil {
			return err
		}
		if n != len(buf) {
			return io.ErrShortWrite
		}
	}
	return nil
}

// ParseEndpoint parses a peer's host:port.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	dst, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &Endpoint{src: b.local, dst: dst}, nil
}

// BatchSize reports the platform maximum before Open (128 on Linux, 1
// elsewhere). WireGuard sizes pools before opening the socket and queries
// again when starting its receiver. A plain PacketConn reports 1 while
// open but still accepts larger sends from those preallocated batches.
func (b *Bind) BatchSize() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.socket == nil {
		return defaultBatchSize
	}
	return b.socket.batchSize()
}

// SetMark supports only 0; mark sockets in the listen function instead.
func (*Bind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.ErrUnsupported
	}
	return nil
}

// Endpoint is a peer address with the bind's fixed source.
type Endpoint struct {
	src netip.Addr
	dst netip.AddrPort
}

// ClearSrc does nothing: the source is fixed.
func (*Endpoint) ClearSrc() {}

// SrcToString returns the source address.
func (e *Endpoint) SrcToString() string { return e.src.String() }

// DstToString returns the peer's host:port.
func (e *Endpoint) DstToString() string { return e.dst.String() }

// SrcIP returns the source address.
func (e *Endpoint) SrcIP() netip.Addr { return e.src }

// DstIP returns the peer's address.
func (e *Endpoint) DstIP() netip.Addr { return e.dst.Addr() }

// DstToBytes returns the peer's address and port for cookie MACs.
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary() // ParseEndpoint established a valid AddrPort.
	return b
}
