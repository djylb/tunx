//go:build linux && !android

package wgbind

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/djylb/holepunch/udpsock"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	defaultBatchSize = conn.IdealBatchSize
	maxPayload       = 1<<16 - 1
)

// Both x/net IP packages alias the same Message type.
type batchConn interface {
	ReadBatch(msgs []ipv4.Message, flags int) (int, error)
	WriteBatch(msgs []ipv4.Message, flags int) (int, error)
}

type batchSocket struct {
	packetSocket
	pc     batchConn
	gso    atomic.Bool
	gro    bool
	closed atomic.Bool
	rxMu   sync.Mutex
	rx     receiver
}

func newSocket(s packetSocket) socket {
	c, ok := s.PacketConn.(syscall.Conn)
	if !ok {
		return s
	}
	raw, err := c.SyscallConn()
	if err != nil || raw == nil {
		return s
	}
	b := &batchSocket{packetSocket: s}
	udp := rawUDP{PacketConn: s.PacketConn, raw: raw}
	if s.local.Is4() {
		b.pc = ipv4.NewPacketConn(udp)
	} else {
		b.pc = ipv6.NewPacketConn(udp)
	}
	// Only enable GRO when we can query its state.
	if err := raw.Control(func(fd uintptr) {
		_, err := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT)
		b.gso.Store(err == nil)
		gro, err := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO)
		b.gro = err == nil && (gro != 0 || unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil)
	}); err != nil {
		return s
	}
	return b
}

// x/net requires a net.Conn with ReadMsgUDP to identify UDP, even for
// PacketConn wrappers exposing only syscall.Conn. Batch I/O uses the raw
// connection exclusively, preserving the original descriptor and poller.
type rawUDP struct {
	net.PacketConn
	raw syscall.RawConn
}

func (u rawUDP) SyscallConn() (syscall.RawConn, error) { return u.raw, nil }
func (rawUDP) RemoteAddr() net.Addr                    { return nil }
func (rawUDP) Read([]byte) (int, error)                { return 0, errors.ErrUnsupported }
func (rawUDP) Write([]byte) (int, error)               { return 0, errors.ErrUnsupported }
func (rawUDP) ReadMsgUDP([]byte, []byte) (int, int, int, *net.UDPAddr, error) {
	return 0, 0, 0, nil, errors.ErrUnsupported
}

func (*batchSocket) batchSize() int { return defaultBatchSize }

func (s *batchSocket) Close() error {
	s.closed.Store(true)
	return s.PacketConn.Close()
}

type sendBatch struct {
	addr    net.UDPAddr
	ip      [net.IPv6len]byte
	msgs    [defaultBatchSize]ipv4.Message
	control [defaultBatchSize][unix.SizeofCmsghdr + 8 + udpsock.ControlSize]byte
}

// segmentSpace is the room of a UDP_SEGMENT control message. That of the
// source address follows it.
var segmentSpace = unix.CmsgSpace(2)

// Only the uint16 segment size changes between sends, and what follows it.
var sendPool = sync.Pool{New: func() any {
	b := new(sendBatch)
	h := unix.Cmsghdr{Level: unix.SOL_UDP, Type: unix.UDP_SEGMENT}
	h.SetLen(unix.CmsgLen(2))
	if _, err := binary.Encode(b.control[0][:], binary.NativeEndian, h); err != nil {
		panic(err) // fixed-size native header
	}
	for i := 1; i < len(b.control); i++ {
		b.control[i] = b.control[0]
	}
	return b
}}

func (s *batchSocket) send(bufs [][]byte, e *Endpoint) error {
	dst, src := e.dst, e.source()
	b := sendPool.Get().(*sendBatch)
	defer sendPool.Put(b)
	b.ip = dst.Addr().As16()
	b.addr = net.UDPAddr{IP: b.ip[:], Zone: dst.Addr().Zone(), Port: int(dst.Port())}
	limit := maxPayload - 8 // UDP header
	if dst.Addr().Is4() {
		b.addr.IP = b.ip[12:]
		limit -= 20 // IPv4 total length also includes the IP header
	}
	for len(bufs) > 0 {
		msgs := b.pack(bufs, limit, s.gso.Load(), src)
		sent, err := s.pc.WriteBatch(msgs, 0)
		// sendmmsg can accept a prefix. Never replay that prefix, even
		// if the next GSO message fails. On syscall error n can be -1.
		for i := range sent {
			bufs = bufs[len(msgs[i].Buffers):]
		}
		segmented := err != nil && sent < len(msgs) && len(msgs[max(sent, 0)].Buffers) > 1
		clear(msgs)
		switch {
		case err == nil:
		case segmented && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)):
			s.gso.Store(false)
			continue
		case src.IsValid():
			// The host may have lost that address (EINVAL for one).
			e.ClearSrc()
			src = netip.Addr{}
			continue
		case segmented && errors.Is(err, unix.EINVAL):
			s.gso.Store(false)
			continue
		default:
			return err
		}
		if sent == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// One Send has one destination. Each UDP_SEGMENT message gathers at most
// 64 consecutive datagrams (UDP_MAX_SEGMENTS), with equal lengths except
// for an optional shorter last datagram. Stay within 65535 bytes including
// the applicable headers. Scatter/gather leaves caller buffers untouched.
// A valid src is named as the source of each message.
func (b *sendBatch) pack(bufs [][]byte, limit int, gso bool, src netip.Addr) []ipv4.Message {
	n := 0
	for len(bufs) > 0 && n < len(b.msgs) {
		size := len(bufs[0])
		count := 1
		if gso && size > 0 {
			for count < min(64, len(bufs)) {
				next := len(bufs[count])
				if next == 0 || next > size || count*size+next > limit {
					break
				}
				count++
				if next < size {
					break
				}
			}
		}
		m := &b.msgs[n]
		m.Addr, m.Buffers = &b.addr, bufs[:count:count]
		control := b.control[n][segmentSpace:segmentSpace]
		if count > 1 {
			control = b.control[n][:segmentSpace]
			binary.NativeEndian.PutUint16(control[unix.CmsgLen(0):], uint16(size))
		}
		if control = udpsock.AppendSrcAddr(control, src); len(control) != 0 {
			m.OOB = control
		}
		bufs = bufs[count:]
		n++
	}
	return b.msgs[:n]
}

// WireGuard supplies full-sized buffers. Read directly into them until
// a GRO aggregate expands the batch. Only short buffers and the tail that
// would otherwise be overwritten by expansion need private storage.
type receiver struct {
	msgs    [defaultBatchSize]ipv4.Message
	bufs    [defaultBatchSize][]byte
	control [defaultBatchSize][128]byte // room for GRO alongside listener options
	saved   [defaultBatchSize]aggregate
	pending []aggregate
	last    *Endpoint
}

type aggregate struct {
	data            []byte
	peer            *Endpoint
	offset, segment int
}

func (s *batchSocket) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	r := &s.rx
	if len(r.pending) > 0 {
		return r.drain(packets, sizes, eps), nil
	}
	msgs := r.msgs[:min(len(packets), defaultBatchSize)]
	defer clear(r.bufs[:len(msgs)])
	for i := range msgs {
		r.bufs[i] = packets[i]
		msgs[i].Buffers = r.bufs[i : i+1 : i+1]
		if s.gro || s.reports {
			msgs[i].OOB = r.control[i][:]
		}
		if s.gro {
			if len(packets[i]) < maxPayload {
				a := &r.saved[i]
				if cap(a.data) < maxPayload {
					a.data = make([]byte, maxPayload)
				}
				r.bufs[i] = a.data[:maxPayload]
			}
		}
	}
	n, err := s.pc.ReadBatch(msgs, 0)
	if err != nil {
		return 0, err
	}
	direct := n
	for i := range n {
		m := &msgs[i]
		// Endpoints escape to WireGuard, which may clear their source.
		// Adjacent packets on the same path can share one until then.
		dst := unmapped(m.Addr.(*net.UDPAddr).AddrPort())
		var src netip.Addr
		if s.reports {
			src, _ = udpsock.DstAddr(m.OOB[:m.NN])
		}
		if r.last == nil || r.last.dst != dst || r.last.source() != src {
			r.last = &Endpoint{local: s.local, src: src, dst: dst}
		}
		segment, err := groSize(m.OOB[:m.NN])
		if err != nil {
			return 0, err
		}
		// If ancillary data was cut short, a missing GRO size could
		// turn multiple datagrams into a single bogus packet.
		if s.gro && segment == 0 && m.Flags&unix.MSG_CTRUNC != 0 {
			return 0, io.ErrUnexpectedEOF
		}
		if segment > 0 && segment < m.N {
			direct = min(direct, i)
		}
		if i < direct {
			sizes[i], eps[i] = m.N, r.last
			if s.gro && len(packets[i]) < maxPayload {
				sizes[i] = copy(packets[i], r.bufs[i][:m.N])
			}
			continue
		}
		a := &r.saved[i]
		a.data = append(a.data[:0], r.bufs[i][:m.N]...)
		a.peer, a.offset, a.segment = r.last, 0, segment
	}
	r.pending = r.saved[direct:n]
	return direct + r.drain(packets[direct:], sizes[direct:], eps[direct:]), nil
}

// Keep excess segments in socket order for callers with small batches.
// Truncate each datagram separately, just as ReadFrom would.
func (r *receiver) drain(packets [][]byte, sizes []int, eps []conn.Endpoint) int {
	n := 0
	for len(r.pending) > 0 && n < len(packets) {
		a := &r.pending[0]
		end := len(a.data)
		if a.segment > 0 {
			end = min(end, a.offset+a.segment)
		}
		sizes[n], eps[n] = copy(packets[n], a.data[a.offset:end]), a.peer
		n++
		a.offset = end
		if end == len(a.data) {
			r.pending = r.pending[1:]
		}
	}
	return n
}

func groSize(control []byte) (int, error) {
	for len(control) >= unix.SizeofCmsghdr {
		h, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, err
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_GRO {
			if len(data) < 4 {
				return 0, io.ErrUnexpectedEOF
			}
			// Linux reports the receive segment size as a native int.
			return int(binary.NativeEndian.Uint32(data)), nil
		}
		control = rest
	}
	return 0, nil
}
