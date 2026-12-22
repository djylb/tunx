package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/djylb/timeshim"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// ErrRequestDone means the request was already decided or canceled.
var ErrRequestDone = errors.New("netstack: TCP request already resolved")

// TCPRequest describes an opening SYN. Flow and Packet are read-only.
// Packet is a copy of the entire IP packet and may be retained. The methods
// are safe for concurrent use. Only the first decision takes effect, and
// all later calls to Accept or Refuse return ErrRequestDone.
type TCPRequest struct {
	Flow   Flow
	Packet []byte
	state  *pendingTCP
}

type pendingTCP struct {
	context func() context.Context
	cancel  context.CancelFunc
	owner   *tcpForwarder
	id      stack.TransportEndpointID
	// Protected by owner.mu.
	req       *tcp.ForwarderRequest
	handshake *waiter.Queue
}

type tcpForwarder struct {
	stack    *Stack
	pending  map[stack.TransportEndpointID]*TCPRequest
	mu       sync.Mutex
	inflight sync.WaitGroup
}

// Context ends on a decision, callback return, a peer reset, stack closure
// or TCPRequestTimeout. Use it for dialing, not for the accepted stream.
func (r *TCPRequest) Context() context.Context { return r.state.context() }

// Accept starts the handshake and waits for its completion. On success
// the caller owns the connection, which supports CloseRead and CloseWrite.
func (r *TCPRequest) Accept() (net.Conn, error) {
	p := r.state
	f := p.owner
	f.mu.Lock()
	if p.context().Err() != nil || f.stack.isClosed() {
		f.mu.Unlock()
		return nil, ErrRequestDone
	}
	p.cancel()
	q := new(waiter.Queue)
	p.handshake = q
	f.mu.Unlock()

	ep, err := p.req.CreateEndpoint(q)
	f.mu.Lock()
	defer f.mu.Unlock()
	p.complete(false)
	if err != nil {
		return nil, fmt.Errorf("netstack: TCP handshake: %s", err)
	}
	if f.stack.isClosed() {
		ep.Close()
		return nil, net.ErrClosed
	}
	return f.stack.tcpConn(q, ep), nil
}

// Refuse sends a reset if reset is true, otherwise it drops the SYN
// silently, for example when the caller sends its own ICMP error.
func (r *TCPRequest) Refuse(reset bool) error {
	p := r.state
	f := p.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.context().Err() != nil || f.stack.isClosed() {
		return ErrRequestDone
	}
	p.drop(reset)
	return nil
}

// drop cancels even before the transport has delivered its request. In
// that case dispatch will release the transport's reference on arrival.
// Caller holds owner.mu.
func (p *pendingTCP) drop(reset bool) {
	p.cancel()
	if p.req != nil && p.handshake == nil {
		p.complete(reset)
	}
}

func (p *pendingTCP) complete(reset bool) {
	p.req.Complete(reset)
	p.req = nil
	delete(p.owner.pending, p.id)
	p.owner.inflight.Done()
}

func (s *Stack) forwardTCP(c Config) {
	f := &tcpForwarder{stack: s, pending: make(map[stack.TransportEndpointID]*TCPRequest)}
	s.tcp = f
	fw := tcp.NewForwarder(s.ip, 0, c.MaxPendingTCP, func(req *tcp.ForwarderRequest) {
		f.mu.Lock()
		r := f.pending[req.ID()]
		p := r.state
		p.req = req
		if p.context().Err() != nil || s.isClosed() {
			p.drop(false)
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
		defer func() { _ = r.Refuse(false) }()
		c.OnTCP(r)
	})
	s.ip.SetTransportProtocolHandler(tcp.ProtocolNumber, func(id stack.TransportEndpointID, b *stack.PacketBuffer) bool {
		h := header.TCP(b.TransportHeader().Slice())
		if len(h) < header.TCPMinimumSize {
			return false
		}
		flags := h.Flags()
		if flags.Contains(header.TCPFlagRst) {
			_, valid, ok := header.TCPValid(h, b.Data().Checksum, uint16(b.Data().Size()), id.Remote.Addr(), id.Local.Addr(), b.RXChecksumValidated)
			if ok && valid {
				f.mu.Lock()
				if r := f.pending[id]; r != nil {
					r.state.drop(false)
				}
				f.mu.Unlock()
			}
			return true
		}
		if !flags.Contains(header.TCPFlagSyn) || flags.Intersects(header.TCPFlagAck|header.TCPFlagFin) {
			return false
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		// Reserve the tuple synchronously. The transport validates the SYN
		// and dispatches only an admitted request on a separate goroutine.
		if f.pending[id] != nil || len(f.pending) >= c.MaxPendingTCP || s.isClosed() {
			return true
		}
		if !fw.HandlePacket(id, b) {
			return false
		}
		ctx, cancel := timeshim.WithTimeout(context.Background(), s.clock, c.TCPRequestTimeout)
		p := &pendingTCP{context: func() context.Context { return ctx }, owner: f, id: id}
		f.pending[id] = &TCPRequest{Flow: flowOf(id), Packet: packetBytes(b), state: p}
		f.inflight.Add(1)
		stop := context.AfterFunc(ctx, func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			p.drop(false)
		})
		p.cancel = func() { stop(); cancel() }
		return true
	})
}

// After NIC removal a new handshake cannot find a route. Wake handshakes
// already waiting on their transport queue and drain transport references
// before destroying the protocols. User code never holds an inflight slot
// past cancellation.
func (f *tcpForwarder) close() {
	f.mu.Lock()
	for _, r := range f.pending {
		p := r.state
		if p.handshake != nil {
			p.handshake.Notify(waiter.WritableEvents)
		} else {
			p.drop(false)
		}
	}
	f.mu.Unlock()
	f.inflight.Wait()
}
