// Package wgbind is a WireGuard conn.Bind on one local address, or on the
// wildcard address.
//
// The sockets come from an injected listen function, so the caller decides
// how they are created (namespace, interface binding, socket options). On a
// specific address every packet leaves from it, also after a peer roams. On
// the wildcard address a peer is answered from the address it sent to, which
// is what its NAT or firewall lets in; a peer not heard yet, and any peer of a
// socket that cannot name addresses, gets the source the system chooses.
package wgbind

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/djylb/holepunch/udpsock"
	"golang.zx2c4.com/wireguard/conn"
)

// ErrAddress reports a local address the bind cannot use (multicast or
// IPv4-mapped) or a socket bound elsewhere than requested.
var ErrAddress = errors.New("wgbind: invalid local address")

// ListenFunc opens a UDP socket; network is "udp4" or "udp6" and address
// is host:port, port 0 for any. It carries its own context.
// On Linux, exposing syscall.Conn opts into direct batch I/O on the UDP
// descriptor. Wrappers that need ReadFrom and WriteTo must hide it.
type ListenFunc func(network, address string) (net.PacketConn, error)

// Bind is a conn.Bind over one socket on its local address, or over one for
// each family on [::].
type Bind struct {
	listen  ListenFunc
	local   netip.Addr
	mu      sync.RWMutex
	socket  socket
	v4      socket // the IPv4 socket of [::]
	busy    bool   // an Open is listening
	abort   bool   // Close ran during that Open
	closing bool
}

var _ conn.Bind = (*Bind)(nil)

// New returns a bind that opens its sockets on local with listen: a unicast
// address, 0.0.0.0 for every IPv4 address of the host, or :: for every address
// of both families.
func New(listen ListenFunc, local netip.Addr) (*Bind, error) {
	if listen == nil || !local.IsValid() || local.IsMulticast() || local.Is4In6() {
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
	opened, bound, err := b.openAll(port)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	aborted := b.abort
	if !aborted {
		b.socket = opened[0]
		if len(opened) == 2 {
			b.v4 = opened[1]
		}
	}
	b.mu.Unlock()
	if aborted {
		_ = closeAll(opened)
		return nil, 0, net.ErrClosed
	}
	receive := make([]conn.ReceiveFunc, len(opened))
	for i, s := range opened {
		receive[i] = s.receive
	}
	return receive, bound, nil
}

// freePortTries bounds the search for a port that is free in both families.
const freePortTries = 16

// openAll opens the sockets of the local address at one port, all or none.
func (b *Bind) openAll(port uint16) ([]socket, uint16, error) {
	if b.local != netip.IPv6Unspecified() {
		s, bound, err := b.open(b.local, port)
		if err != nil {
			return nil, 0, err
		}
		return []socket{s}, bound, nil
	}
	for try := 1; ; try++ {
		v6, bound, err := b.open(b.local, port)
		if err != nil {
			return nil, 0, err
		}
		v4, _, err := b.open(netip.IPv4Unspecified(), bound)
		if err == nil {
			return []socket{v6, v4}, bound, nil
		}
		_ = v6.Close()
		if port != 0 || try == freePortTries {
			return nil, 0, err
		}
	}
}

// open listens on local. Each socket serves one family.
func (b *Bind) open(local netip.Addr, port uint16) (socket, uint16, error) {
	network := "udp4"
	if local.Is6() {
		network = "udp6"
	}
	s, err := b.listen(network, netip.AddrPortFrom(local, port).String())
	if err != nil {
		return nil, 0, err
	}
	ap, err := netip.ParseAddrPort(s.LocalAddr().String())
	if err != nil || ap.Addr() != local || port != 0 && ap.Port() != port {
		_ = s.Close()
		return nil, 0, ErrAddress
	}
	p := packetSocket{PacketConn: s, local: local}
	if local.IsUnspecified() && udpsock.EnableDstAddr(s) == nil {
		p.reports = true
		p.named, _ = s.(messageConn)
	}
	return newSocket(p), ap.Port(), nil
}

func closeAll(sockets []socket) error {
	errs := make([]error, len(sockets))
	for i, s := range sockets {
		errs[i] = s.Close()
	}
	return errors.Join(errs...)
}

// Each Open owns its I/O state. A stale receive function or an in-flight
// send must never follow a Close and reopen onto the next socket.
type socket interface {
	io.Closer
	receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error)
	send(bufs [][]byte, e *Endpoint) error
	batchSize() int
}

// messageConn carries the control messages that name local addresses.
type messageConn interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, from netip.AddrPort, err error)
	WriteMsgUDPAddrPort(b, oob []byte, to netip.AddrPort) (n, oobn int, err error)
}

type packetSocket struct {
	net.PacketConn
	local   netip.Addr
	reports bool        // the wildcard address, and the system tells which one a datagram reached
	named   messageConn // the way to that where sockets have no batches
}

func (packetSocket) batchSize() int { return 1 }

func (s packetSocket) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if s.named != nil {
		oob := make([]byte, udpsock.ControlSize)
		n, oobn, _, from, err := s.named.ReadMsgUDPAddrPort(packets[0], oob)
		if err != nil {
			return 0, err
		}
		e := &Endpoint{local: s.local, dst: unmapped(from)}
		e.src, _ = udpsock.DstAddr(oob[:oobn])
		sizes[0], eps[0] = n, e
		return 1, nil
	}
	for {
		n, from, err := s.ReadFrom(packets[0])
		if err != nil {
			return 0, err
		}
		if dst, err := netip.ParseAddrPort(from.String()); err == nil {
			sizes[0], eps[0] = n, &Endpoint{local: s.local, dst: dst}
			return 1, nil
		}
	}
}

// unmapped is the form of a peer's address that ParseEndpoint gives.
func unmapped(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

// Close closes the sockets; an Open in progress fails with net.ErrClosed.
func (b *Bind) Close() error {
	b.mu.Lock()
	var open []socket
	for _, s := range []socket{b.socket, b.v4} {
		if s != nil {
			open = append(open, s)
		}
	}
	b.socket, b.v4 = nil, nil
	if open != nil {
		b.closing = true
	}
	if b.busy {
		b.abort = true
	}
	b.mu.Unlock()
	if open == nil {
		return nil
	}
	err := closeAll(open)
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
	if b.v4 != nil && e.dst.Addr().Is4() {
		s = b.v4
	}
	b.mu.RUnlock()
	if s == nil {
		return net.ErrClosed
	}
	return s.send(bufs, e)
}

func (s packetSocket) send(bufs [][]byte, e *Endpoint) error {
	if s.named != nil {
		return s.sendNamed(bufs, e)
	}
	to := net.UDPAddrFromAddrPort(e.dst)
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

func (s packetSocket) sendNamed(bufs [][]byte, e *Endpoint) error {
	oob := udpsock.AppendSrcAddr(nil, e.source())
	for len(bufs) > 0 {
		n, _, err := s.named.WriteMsgUDPAddrPort(bufs[0], oob, e.dst)
		if err != nil && oob != nil {
			e.ClearSrc() // the host may have lost that address
			oob = nil
			continue
		}
		if err != nil {
			return err
		}
		if n != len(bufs[0]) {
			return io.ErrShortWrite
		}
		bufs = bufs[1:]
	}
	return nil
}

// ParseEndpoint parses a peer's host:port.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	dst, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &Endpoint{local: b.local, dst: dst}, nil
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

// Endpoint is a peer address with the source of what is sent to it.
type Endpoint struct {
	local   netip.Addr // of the socket
	src     netip.Addr // the address the peer sent to, known on the wildcard address only
	cleared atomic.Bool
	dst     netip.AddrPort
}

// source is the address to name when sending; the zero Addr leaves it to the
// socket.
func (e *Endpoint) source() netip.Addr {
	if e.cleared.Load() {
		return netip.Addr{}
	}
	return e.src
}

// ClearSrc leaves the source to the system again until the peer is next heard.
// That of a specific local address is fixed.
func (e *Endpoint) ClearSrc() { e.cleared.Store(true) }

// SrcToString returns the source address.
func (e *Endpoint) SrcToString() string { return e.SrcIP().String() }

// DstToString returns the peer's host:port.
func (e *Endpoint) DstToString() string { return e.dst.String() }

// SrcIP returns the source address, the wildcard address while the system
// chooses it.
func (e *Endpoint) SrcIP() netip.Addr {
	if src := e.source(); src.IsValid() {
		return src
	}
	return e.local
}

// DstIP returns the peer's address.
func (e *Endpoint) DstIP() netip.Addr { return e.dst.Addr() }

// DstToBytes returns the peer's address and port for cookie MACs.
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary() // ParseEndpoint established a valid AddrPort.
	return b
}
