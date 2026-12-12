package wgbind

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func listenUDP(network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

func TestNewRejectsAddresses(t *testing.T) {
	for _, a := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("::ffff:127.0.0.1")} {
		if _, err := New(listenUDP, a); !errors.Is(err, ErrAddress) {
			t.Errorf("New(%v) = %v", a, err)
		}
	}
}

// Packets flow both ways on the explicit address; endpoints carry it as
// their source; a second Open fails until Close.
func TestRoundTrip(t *testing.T) {
	b, err := New(listenUDP, loopback)
	if err != nil {
		t.Fatal(err)
	}
	recv, port, err := b.Open(0)
	if err != nil || len(recv) != 1 || port == 0 {
		t.Fatalf("Open: %v %d %v", recv, port, err)
	}
	defer func() { _ = b.Close() }()
	if _, _, err := b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("second Open: %v", err)
	}
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	ep, err := b.ParseEndpoint(peer.LocalAddr().String())
	if err != nil || ep.SrcIP() != loopback || ep.SrcToString() != "127.0.0.1" {
		t.Fatalf("endpoint %v %v", ep, err)
	}
	if err := b.Send([][]byte{[]byte("ping")}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := peer.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping" || from.(*net.UDPAddr).AddrPort() != netip.AddrPortFrom(loopback, port) {
		t.Fatalf("peer got %q from %v: %v", buf[:n], from, err)
	}
	if _, err := peer.WriteTo([]byte("pong"), from); err != nil {
		t.Fatal(err)
	}
	sizes, eps := make([]int, 1), make([]conn.Endpoint, 1)
	if k, err := recv[0]([][]byte{buf}, sizes, eps); err != nil || k != 1 || string(buf[:sizes[0]]) != "pong" || eps[0].DstToString() != peer.LocalAddr().String() {
		t.Fatalf("receive %d %q %v", k, buf[:sizes[0]], err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{[]byte("x")}, ep); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send after Close: %v", err)
	}
	if _, _, err := b.Open(port); err != nil {
		t.Fatalf("reopen: %v", err)
	}
}

// elsewhere is a socket that reports another local address.
type elsewhere struct{ net.PacketConn }

func (elsewhere) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1} }

// A socket bound elsewhere than requested is refused and closed.
func TestOpenChecksBinding(t *testing.T) {
	var got net.PacketConn
	listen := func(network, address string) (net.PacketConn, error) {
		s, err := listenUDP(network, address)
		got = s
		return elsewhere{s}, err
	}
	b, err := New(listen, loopback)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(0); !errors.Is(err, ErrAddress) {
		t.Fatalf("Open = %v", err)
	}
	if got == nil {
		t.Fatal("listen not called")
	}
	if _, err := got.WriteTo([]byte("x"), got.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("mismatched socket left open: %v", err)
	}
}

// Close during Open makes that Open fail and close its socket.
func TestCloseAbortsOpen(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	listen := func(network, address string) (net.PacketConn, error) {
		if first {
			first = false
			close(entered)
			<-release
		}
		return listenUDP(network, address)
	}
	b, err := New(listen, loopback)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := b.Open(0); done <- err }()
	<-entered
	_ = b.Close()
	close(release)
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Open = %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("Open after abort: %v", err)
	}
	_ = b.Close()
}

func TestSendWrongEndpoint(t *testing.T) {
	b, _ := New(listenUDP, loopback)
	if err := b.Send(nil, &conn.StdNetEndpoint{}); !errors.Is(err, conn.ErrWrongEndpointType) {
		t.Fatal(err)
	}
	if b.SetMark(1) == nil || b.SetMark(0) != nil || b.BatchSize() != defaultBatchSize {
		t.Fatal("SetMark/BatchSize")
	}
}

// Hide SyscallConn, as a user-space PacketConn would.
type plainConn struct{ net.PacketConn }

func TestPacketConnFallback(t *testing.T) {
	listen := func(network, address string) (net.PacketConn, error) {
		s, err := listenUDP(network, address)
		return plainConn{s}, err
	}
	b, err := New(listen, loopback)
	if err != nil {
		t.Fatal(err)
	}
	recv, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if got := b.BatchSize(); got != 1 {
		t.Fatalf("plain PacketConn batch size = %d", got)
	}
	ep, err := b.ParseEndpoint(netip.AddrPortFrom(loopback, port).String())
	if err != nil {
		t.Fatal(err)
	}
	bufs := [][]byte{[]byte("first"), []byte("second")}
	if err := b.Send(bufs, ep); err != nil {
		t.Fatal(err)
	}
	packets := [][]byte{make([]byte, 32)}
	sizes, eps := make([]int, 1), make([]conn.Endpoint, 1)
	for _, want := range bufs {
		n, err := recv[0](packets, sizes, eps)
		if err != nil || n != 1 || string(packets[0][:sizes[0]]) != string(want) || eps[0].DstToString() != ep.DstToString() {
			t.Fatalf("receive = %d, %q, %v, %v", n, packets[0][:sizes[0]], eps, err)
		}
	}
}
