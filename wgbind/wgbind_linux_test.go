//go:build linux && !android

package wgbind

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

func openBatch(t *testing.T, listen ListenFunc, local netip.Addr) (*Bind, conn.ReceiveFunc, netip.AddrPort) {
	t.Helper()
	b, err := New(listen, local)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.BatchSize(); got != conn.IdealBatchSize {
		t.Fatalf("before Open: BatchSize = %d", got)
	}
	recv, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if got := b.BatchSize(); got != conn.IdealBatchSize {
		t.Fatalf("after Open: BatchSize = %d", got)
	}
	return b, recv[0], netip.AddrPortFrom(local, port)
}

// Expose the raw socket without implementing net.Conn or ReadMsgUDP.
type wrappedUDP struct {
	net.PacketConn
	syscall.Conn
}

func TestBatchReceiveSenders(t *testing.T) {
	listen := func(network, address string) (net.PacketConn, error) {
		s, err := listenUDP(network, address)
		if err != nil {
			return nil, err
		}
		return wrappedUDP{s, s.(syscall.Conn)}, nil
	}
	b, recv, local := openBatch(t, listen, loopback)
	peers := make([]net.PacketConn, 2)
	for i := range peers {
		p, err := listenUDP("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		peers[i] = p
	}
	order := []int{0, 1, 0}
	packets := make([][]byte, len(order))
	for i, peer := range order {
		packets[i] = make([]byte, 16)
		if _, err := peers[peer].WriteTo([]byte{byte(i)}, net.UDPAddrFromAddrPort(local)); err != nil {
			t.Fatal(err)
		}
	}
	sizes, eps := make([]int, len(order)), make([]conn.Endpoint, len(order))
	if n, err := recv(packets, sizes, eps); err != nil || n != len(order) {
		t.Fatalf("received %d in one batch: %v", n, err)
	}
	for i, peer := range order {
		if sizes[i] != 1 || packets[i][0] != byte(i) || eps[i].DstToString() != peers[peer].LocalAddr().String() || eps[i].SrcIP() != loopback {
			t.Fatalf("packet %d: %v from %v", i, packets[i][:sizes[i]], eps[i])
		}
		if err := b.Send([][]byte{packets[i][:1]}, eps[i]); err != nil {
			t.Fatal(err)
		}
		n, from, err := peers[peer].ReadFrom(packets[i])
		if err != nil || n != 1 || packets[i][0] != byte(i) || from.String() != local.String() {
			t.Fatalf("reply %d: n=%d from %v: %v", i, n, from, err)
		}
	}
}

func TestBatchSend(t *testing.T) {
	for _, local := range []netip.Addr{loopback, netip.IPv6Loopback()} {
		t.Run(local.String(), func(t *testing.T) {
			if local.Is6() {
				probe, err := listenUDP("udp6", "[::1]:0")
				if err != nil {
					t.Skipf("no IPv6 loopback: %v", err)
				}
				_ = probe.Close()
			}
			sender, _, from := openBatch(t, listenUDP, local)
			receiver, recv, to := openBatch(t, listenUDP, local)
			ep, err := sender.ParseEndpoint(to.String())
			if err != nil {
				t.Fatal(err)
			}
			var bufs [][]byte
			for i, size := range []int{1420, 1420, 17, 1420, 1420, 0, 6, 4, 5} {
				bufs = append(bufs, bytes.Repeat([]byte{byte(i + 1)}, size))
			}
			if err := sender.Send(bufs, ep); err != nil {
				t.Fatal(err)
			}
			rx := receiver.socket.(*batchSocket)
			packets := [][]byte{make([]byte, 1420), make([]byte, 1420)}
			sizes, eps := make([]int, len(packets)), make([]conn.Endpoint, len(packets))
			spill := false
			for i := 0; i < len(bufs); {
				n, err := recv(packets, sizes, eps)
				if err != nil || n == 0 || n > len(bufs)-i {
					t.Fatalf("receive at %d: %d, %v", i, n, err)
				}
				spill = spill || len(rx.rx.pending) > 0
				for j := range n {
					if !bytes.Equal(packets[j][:sizes[j]], bufs[i+j]) || eps[j].DstToString() != from.String() || eps[j].SrcIP() != local {
						t.Fatalf("packet %d: length %d from %v", i+j, sizes[j], eps[j])
					}
				}
				i += n
			}
			t.Logf("UDP_SEGMENT after send=%t, UDP_GRO enabled=%t, GRO overflow observed=%t", sender.socket.(*batchSocket).gso.Load(), rx.gro, spill)
		})
	}
}

// Signal after recvmmsg has actually found an empty socket. Closing must
// unblock the poller without acquiring the receive lock.
type observeRead struct {
	syscall.RawConn
	entered chan struct{}
}

func (o observeRead) Read(f func(uintptr) bool) error {
	return o.RawConn.Read(func(fd uintptr) bool {
		done := f(fd)
		if !done {
			select {
			case o.entered <- struct{}{}:
			default:
			}
		}
		return done
	})
}

func (o observeRead) SyscallConn() (syscall.RawConn, error) { return o, nil }

func TestCloseDuringReceive(t *testing.T) {
	entered := make(chan struct{}, 1)
	listen := func(network, address string) (net.PacketConn, error) {
		s, err := listenUDP(network, address)
		if err != nil {
			return nil, err
		}
		raw, err := s.(syscall.Conn).SyscallConn()
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		return wrappedUDP{s, observeRead{raw, entered}}, nil
	}
	b, recv, _ := openBatch(t, listen, loopback)
	read := func() error {
		_, err := recv([][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1))
		return err
	}
	done := make(chan error, 1)
	go func() { done <- read() }()
	<-entered
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("blocked receive: %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := read(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stale receive: %v", err)
	}
}

// Accept a prefix, then reject the next coalesced message like a device
// without TX checksumming. Record only datagrams accepted by the writer.
type failingGSO struct {
	batchConn
	t     *testing.T
	got   []byte
	calls int
}

func (f *failingGSO) WriteBatch(msgs []ipv4.Message, _ int) (int, error) {
	f.calls++
	if f.calls <= 2 {
		h, data, _, err := unix.ParseOneSocketControlMessage(msgs[0].OOB)
		if err != nil || h.Level != unix.SOL_UDP || h.Type != unix.UDP_SEGMENT || int(binary.NativeEndian.Uint16(data)) != len(msgs[0].Buffers[0]) {
			f.t.Fatalf("invalid GSO control: %v %v", h, err)
		}
		if f.calls == 2 {
			return -1, os.NewSyscallError("sendmmsg", unix.EIO)
		}
		msgs = msgs[:1]
	}
	for _, msg := range msgs {
		if f.calls > 2 && (len(msg.OOB) != 0 || len(msg.Buffers) != 1) {
			f.t.Fatal("GSO still in use after EIO")
		}
		for _, buf := range msg.Buffers {
			f.got = append(f.got, buf[0])
		}
	}
	return len(msgs), nil
}

func TestGSOFallback(t *testing.T) {
	w := &failingGSO{t: t}
	s := &batchSocket{pc: w}
	s.gso.Store(true)
	bufs := [][]byte{{1}, {2}, {3, 3}, {4, 4}}
	for range 2 {
		if err := s.send(bufs, &Endpoint{local: loopback, dst: netip.AddrPortFrom(loopback, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	if s.gso.Load() || w.calls != 4 || !bytes.Equal(w.got, []byte{1, 2, 3, 4, 1, 2, 3, 4}) {
		t.Fatalf("GSO=%t calls=%d datagrams=%v", s.gso.Load(), w.calls, w.got)
	}
}

func TestGSOLimits(t *testing.T) {
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 64)
	}
	b := sendPool.Get().(*sendBatch)
	defer sendPool.Put(b)
	msgs := b.pack(bufs, 65507, true, netip.Addr{})
	if len(msgs) != 2 || len(msgs[0].Buffers) != 64 || len(msgs[1].Buffers) != 64 {
		t.Fatalf("segment limit: %d messages", len(msgs))
	}
	clear(msgs)
	msgs = b.pack([][]byte{make([]byte, 32754), make([]byte, 32754), {1}, {2}}, 65507, true, netip.Addr{})
	if len(msgs) != 3 || len(msgs[0].Buffers) != 1 || len(msgs[1].Buffers) != 2 || len(msgs[2].Buffers) != 1 {
		t.Fatalf("length limit and short tail: %d messages", len(msgs))
	}
	clear(msgs)
}

// A full batch with a GRO aggregate between ordinary packets. Exercise
// both the direct receive buffers and overflow without relying on offload.
type mixedReader struct {
	batchConn
}

func (mixedReader) ReadBatch(msgs []ipv4.Message, _ int) (int, error) {
	for i, payload := range []string{"one", "aabbc", "end"} {
		msgs[i].N = copy(msgs[i].Buffers[0], payload)
		msgs[i].Addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, uint16(i+1)))
	}
	m := &msgs[1]
	h := unix.Cmsghdr{Level: unix.SOL_UDP, Type: unix.UDP_GRO}
	h.SetLen(unix.CmsgLen(4))
	if _, err := binary.Encode(m.OOB, binary.NativeEndian, h); err != nil {
		return 0, err
	}
	binary.NativeEndian.PutUint32(m.OOB[unix.CmsgLen(0):], 2)
	m.NN = unix.CmsgSpace(4)
	return 3, nil
}

func TestMixedGRO(t *testing.T) {
	s := &batchSocket{pc: mixedReader{}, gro: true}
	s.local = loopback
	packets := [][]byte{make([]byte, maxPayload), make([]byte, maxPayload), make([]byte, maxPayload)}
	sizes, eps := make([]int, 3), make([]conn.Endpoint, 3)
	want := []string{"one", "aa", "bb", "c", "end"}
	ports := []uint16{1, 2, 2, 2, 3}
	for i := 0; i < len(want); {
		n, err := s.receive(packets, sizes, eps)
		if err != nil || n != min(len(packets), len(want)-i) {
			t.Fatalf("at %d: receive = %d, %v", i, n, err)
		}
		for j := range n {
			got := string(packets[j][:sizes[j]])
			if got != want[i] || eps[j].(*Endpoint).dst.Port() != ports[i] {
				t.Fatalf("packet %d: %q from %v", i, got, eps[j])
			}
			clear(packets[j])
			i++
		}
	}
}
