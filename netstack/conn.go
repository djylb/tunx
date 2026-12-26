package netstack

import (
	"bytes"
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
	stack              *Stack
	q                  *waiter.Queue
	ep                 tcpip.Endpoint
	mu                 sync.Mutex
	rd, wd             deadline
	readClosed, closed bool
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
		c.mu.Lock()
		c.readClosed = true
		c.rd.stop()
		c.mu.Unlock()
		c.q.Notify(waiter.ReadableEvents)
	}
	return err
}

// Abort resets both directions and releases the endpoint. The cause is
// local to the caller and is never sent to the peer.
func (c *tcpConn) Abort(_ error) {
	if c.markClosed() {
		c.ep.Abort()
	}
}

func (c *udpConn) WriteTo(p []byte, a net.Addr) (int, error) {
	if a == nil {
		return c.Write(p)
	}
	addr, ok := a.(*net.UDPAddr)
	if !ok || addr == nil || !addr.AddrPort().IsValid() {
		return 0, net.InvalidAddrError("invalid UDP destination")
	}
	full, _ := fullAddress(netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), addr.AddrPort().Port()))
	return c.write(p, tcpip.WriteOptions{To: &full})
}

func (c *conn) Write(p []byte) (int, error) { return c.write(p, tcpip.WriteOptions{}) }

// Use the endpoint directly so a blocked write can be woken by the same
// clock as a blocked read. Register only on backpressure, then retry
// before waiting to cover a notification racing with registration.
func (c *conn) write(p []byte, opts tcpip.WriteOptions) (int, error) {
	var r bytes.Reader
	var entry *waiter.Entry
	var ready <-chan struct{}
	defer func() {
		if entry != nil {
			c.q.EventUnregister(entry)
		}
	}()
	written := 0
	for {
		if err := c.writeError(); err != nil {
			return written, err
		}
		r.Reset(p[written:])
		n, err := c.ep.Write(&r, opts)
		written += int(n)
		switch err.(type) {
		case nil:
			if written == len(p) {
				return written, nil
			}
			if n == 0 {
				return written, io.ErrNoProgress
			}
		case *tcpip.ErrWouldBlock:
			if ready == nil {
				e, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr | waiter.EventHUp)
				c.q.EventRegister(&e)
				entry, ready = &e, ch
				continue
			}
			select {
			case <-ready:
			case <-c.stack.done:
				return written, net.ErrClosed
			}
		default:
			return written, &net.OpError{Op: "write", Addr: c.RemoteAddr(), Err: errors.New(err.String())}
		}
	}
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
	if c.readClosed {
		return net.ErrClosed
	}
	return c.ioErrorLocked(&c.rd)
}

func (c *conn) writeError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ioErrorLocked(&c.wd)
}

func (c *conn) ioErrorLocked(d *deadline) error {
	if c.closed || c.stack.isClosed() {
		return net.ErrClosed
	}
	if !d.at.IsZero() && !d.at.After(c.stack.clock.Now()) {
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

type deadline struct {
	at    time.Time
	timer timeshim.Timer
}

func (d *deadline) stop() {
	if d.timer != nil {
		d.timer.Stop()
	}
	d.at = time.Time{}
}

func (c *conn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, waiter.ReadableEvents|waiter.WritableEvents)
}
func (c *conn) SetReadDeadline(t time.Time) error  { return c.setDeadline(t, waiter.ReadableEvents) }
func (c *conn) SetWriteDeadline(t time.Time) error { return c.setDeadline(t, waiter.WritableEvents) }

func (c *conn) setDeadline(t time.Time, events waiter.EventMask) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.stack.isClosed() {
		return net.ErrClosed
	}
	if events&waiter.ReadableEvents != 0 && !c.readClosed {
		c.rd.at = t
		c.schedule(&c.rd, waiter.ReadableEvents)
	}
	if events&waiter.WritableEvents != 0 {
		c.wd.at = t
		c.schedule(&c.wd, waiter.WritableEvents)
	}
	return nil
}

// schedule runs with mu held. A stale timer or a backwards clock step
// can wake us before the current deadline. Recheck and arm the remaining
// interval in that case, including for times without a monotonic reading.
func (c *conn) schedule(d *deadline, events waiter.EventMask) {
	clock := c.stack.clock
	switch {
	case d.at.IsZero() || !d.at.After(clock.Now()):
		if d.timer != nil {
			d.timer.Stop()
		}
		if !d.at.IsZero() {
			c.q.Notify(events)
		}
	case d.timer == nil:
		d.timer = timeshim.AfterFuncAt(clock, d.at, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.schedule(d, events)
		})
	default:
		timeshim.ResetAt(clock, d.timer, d.at)
	}
}

func (c *conn) markClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.closed = true
	c.rd.stop()
	c.wd.stop()
	c.q.Notify(waiter.ReadableEvents | waiter.WritableEvents)
	return true
}

func (c *conn) Close() error {
	if c.markClosed() {
		return c.Conn.Close()
	}
	return nil
}
