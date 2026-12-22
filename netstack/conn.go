package netstack

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/waiter"
)

type wouldBlockError struct{}

func (wouldBlockError) Error() string { return "netstack: read would block" }

func (wouldBlockError) WouldBlock() bool { return true }

// The same endpoint and event queue serve blocking and nonblocking reads.
// No read is started and no buffer is reserved to watch an idle endpoint.
type conn struct {
	net.Conn
	stack    *Stack
	q        *waiter.Queue
	ep       tcpip.Endpoint
	mu       sync.Mutex
	timer    timeshim.Timer
	deadline time.Time
	closed   bool
}

type tcpConn struct{ *conn }
type udpConn struct{ *conn }

func (s *Stack) tcpConn(q *waiter.Queue, ep tcpip.Endpoint) *tcpConn {
	return &tcpConn{&conn{Conn: gonet.NewTCPConn(q, ep), stack: s, q: q, ep: ep}}
}

func (s *Stack) udpConn(q *waiter.Queue, ep tcpip.Endpoint) *udpConn {
	return &udpConn{&conn{Conn: gonet.NewUDPConn(q, ep), stack: s, q: q, ep: ep}}
}

func (c *tcpConn) CloseWrite() error { return c.Conn.(*gonet.TCPConn).CloseWrite() }

func (c *tcpConn) CloseRead() error {
	err := c.Conn.(*gonet.TCPConn).CloseRead()
	if err == nil {
		c.endRead()
	}
	return err
}

func (c *udpConn) WriteTo(p []byte, a net.Addr) (int, error) {
	return c.Conn.(*gonet.UDPConn).WriteTo(p, a)
}

func (c *udpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var a tcpip.FullAddress
	n, err := c.read(p, &a)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.Addr, a.Port)), nil
}

func (c *conn) readError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.stack.isClosed() {
		return net.ErrClosed
	}
	if !c.deadline.IsZero() && !c.deadline.After(c.stack.clock.Now()) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (c *conn) TryRead(p []byte) (int, error) { return c.tryRead(p, nil) }

func (c *conn) tryRead(p []byte, from *tcpip.FullAddress) (int, error) {
	if err := c.readError(); err != nil {
		return 0, err
	}
	w := tcpip.SliceWriter(p)
	res, err := c.ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: from != nil})
	switch err.(type) {
	case *tcpip.ErrWouldBlock:
		return 0, wouldBlockError{}
	case *tcpip.ErrClosedForReceive:
		return 0, io.EOF
	case nil:
		if from != nil {
			*from = res.RemoteAddr
		}
		if res.Count > 0 {
			c.ep.ModerateRecvBuf(res.Count)
		}
		return res.Count, nil
	default:
		return 0, &net.OpError{Op: "read", Addr: c.RemoteAddr(), Err: errors.New(err.String())}
	}
}

const readEvents = waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp | waiter.EventRdHUp

func (c *conn) Read(p []byte) (int, error) { return c.read(p, nil) }

func (c *conn) read(p []byte, from *tcpip.FullAddress) (int, error) {
	n, err := c.tryRead(p, from)
	if !errors.Is(err, wouldBlockError{}) {
		return n, err
	}
	entry, ready := waiter.NewChannelEntry(readEvents)
	c.q.EventRegister(&entry)
	defer c.q.EventUnregister(&entry)
	for {
		n, err = c.tryRead(p, from)
		if !errors.Is(err, wouldBlockError{}) {
			return n, err
		}
		select {
		case <-ready:
		case <-c.stack.done:
			return 0, net.ErrClosed
		}
	}
}

func (c *conn) NotifyReadable(f func()) func() bool {
	var done, scheduled atomic.Bool
	var entry waiter.Entry
	stop := func() bool {
		if done.Swap(true) {
			return false
		}
		c.q.EventUnregister(&entry)
		return true
	}
	fire := func() {
		if (c.readError() != nil || c.ep.Readiness(readEvents)&readEvents != 0) && stop() {
			f()
		}
	}
	// The queue calls listeners under a read lock, sometimes with the
	// endpoint locked too. Recheck readiness and unregister outside both.
	entry = waiter.NewFunctionEntry(readEvents, func(waiter.EventMask) {
		if !scheduled.Swap(true) {
			go func() {
				scheduled.Store(false)
				fire()
			}()
		}
	})
	c.q.EventRegister(&entry)
	fire()
	return stop
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.stack.isClosed() {
		return net.ErrClosed
	}
	c.deadline = t
	switch {
	case t.IsZero() || !t.After(c.stack.clock.Now()):
		if c.timer != nil {
			c.timer.Stop()
		}
		if !t.IsZero() {
			c.q.Notify(waiter.ReadableEvents)
		}
	case c.timer == nil:
		c.timer = timeshim.AfterFuncAt(c.stack.clock, t, func() { c.q.Notify(waiter.ReadableEvents) })
	default:
		timeshim.ResetAt(c.stack.clock, c.timer, t)
	}
	return nil
}

func (c *conn) endRead() {
	c.mu.Lock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	c.q.Notify(waiter.ReadableEvents)
}

func (c *conn) Close() error {
	c.endRead()
	return c.Conn.Close()
}
