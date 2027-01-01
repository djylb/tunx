package wgbind

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func openWildcard(t *testing.T, listen ListenFunc, local string) (*Bind, []conn.ReceiveFunc, uint16) {
	t.Helper()
	b, err := New(listen, netip.MustParseAddr(local))
	if err != nil {
		t.Fatal(err)
	}
	recv, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, recv, port
}

// exchange has a peer that talks only to at send a packet, and answers it.
func exchange(t *testing.T, b *Bind, recv []conn.ReceiveFunc, at netip.AddrPort, answer func(conn.Endpoint)) conn.Endpoint {
	t.Helper()
	// A connected socket takes datagrams of its peer's address only.
	peer, err := net.Dial("udp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	if _, err := peer.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	type packet struct {
		ep   conn.Endpoint
		data string
		err  error
	}
	got := make(chan packet, len(recv))
	receive := recv[0]
	if at.Addr().Is4() {
		receive = recv[len(recv)-1]
	}
	go func() {
		bufs, sizes, eps := make([][]byte, b.BatchSize()), make([]int, b.BatchSize()), make([]conn.Endpoint, b.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 1500)
		}
		if _, err := receive(bufs, sizes, eps); err != nil {
			got <- packet{err: err}
			return
		}
		got <- packet{ep: eps[0], data: string(bufs[0][:sizes[0]])}
	}()
	var p packet
	select {
	case p = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing received")
	}
	if p.err != nil || p.data != "ping" || p.ep.DstToString() != peer.LocalAddr().String() {
		t.Fatalf("received %q from %v: %v", p.data, p.ep, p.err)
	}
	if answer != nil {
		answer(p.ep)
	}
	// Several equal packets use segmentation where the system has it.
	if err := b.Send([][]byte{[]byte("one"), []byte("two"), []byte("six")}, p.ep); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	for _, want := range []string{"one", "two", "six"} {
		if n, err := peer.Read(buf); err != nil || string(buf[:n]) != want {
			t.Fatalf("peer of %v got %q, want %q: %v", at, buf[:n], want, err)
		}
	}
	return p.ep
}

// On the wildcard address a reply leaves from the address the peer sent to,
// whatever address the system would choose.
func TestWildcardAnswersFromTheAddressReached(t *testing.T) {
	b, recv, port := openWildcard(t, listenUDP, "0.0.0.0")
	hosts := []string{"127.0.0.1"}
	if runtime.GOOS == "linux" {
		// All of 127/8 is local there. Windows receives on these addresses
		// too, but refuses a source that no interface has.
		hosts = append(hosts, "127.0.0.2", "127.0.0.3")
	}
	for _, host := range hosts {
		at := netip.AddrPortFrom(netip.MustParseAddr(host), port)
		if ep := exchange(t, b, recv, at, nil); ep.SrcIP() != at.Addr() || ep.SrcToString() != host {
			t.Errorf("%s: source %v", host, ep.SrcIP())
		}
	}
}

// [::] takes both families on one port.
func TestWildcardBothFamilies(t *testing.T) {
	if c, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skip("no IPv6 here")
	} else {
		_ = c.Close()
	}
	b, recv, port := openWildcard(t, listenUDP, "::")
	if len(recv) != 2 {
		t.Fatalf("%d receivers", len(recv))
	}
	for _, host := range []string{"::1", "127.0.0.1"} {
		at := netip.AddrPortFrom(netip.MustParseAddr(host), port)
		if ep := exchange(t, b, recv, at, nil); ep.SrcIP() != at.Addr() {
			t.Errorf("%s: source %v", host, ep.SrcIP())
		}
	}
	// The port belongs to both, and Close gives up both.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp4", "udp6"} {
		c, err := net.ListenPacket(network, fmt.Sprintf(":%d", port))
		if err != nil {
			t.Fatalf("%s still held: %v", network, err)
		}
		_ = c.Close()
	}
}

// Where one family cannot be opened, the other does not stay open.
func TestWildcardOpensBothOrNone(t *testing.T) {
	var opened []net.PacketConn
	refused := errors.New("refused")
	b, err := New(func(network, address string) (net.PacketConn, error) {
		if network == "udp4" {
			return nil, refused
		}
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		opened = append(opened, c)
		return wildcardAddr{c}, err
	}, netip.IPv6Unspecified())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = b.Open(51820); !errors.Is(err, refused) {
		t.Fatalf("Open = %v", err)
	}
	if len(opened) != 1 {
		t.Fatalf("%d sockets", len(opened))
	}
	if _, err := opened[0].WriteTo([]byte("x"), opened[0].LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket left open: %v", err)
	}
}

type wildcardAddr struct{ net.PacketConn }

func (wildcardAddr) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6unspecified, Port: 51820} }

// The source is a preference: WireGuard clears it to find a new path, and an
// address that left the host must not hold up the peer.
func TestWildcardSourceGoes(t *testing.T) {
	b, recv, port := openWildcard(t, listenUDP, "0.0.0.0")
	at := netip.AddrPortFrom(loopback, port)
	ep := exchange(t, b, recv, at, func(ep conn.Endpoint) {
		ep.ClearSrc()
		if ep.SrcIP() != netip.IPv4Unspecified() {
			t.Errorf("source %v after ClearSrc", ep.SrcIP())
		}
	})
	gone := &Endpoint{local: netip.IPv4Unspecified(), src: netip.MustParseAddr("192.0.2.77"), dst: ep.(*Endpoint).dst}
	if err := b.Send([][]byte{[]byte("one"), []byte("two")}, gone); err != nil {
		t.Fatalf("send from an address the host lost: %v", err)
	}
	// macOS takes any source on the loopback interface.
	if runtime.GOOS != "darwin" && gone.SrcIP() != netip.IPv4Unspecified() {
		t.Errorf("the lost address is still preferred: %v", gone.SrcIP())
	}
}

// A socket that cannot name addresses still serves the wildcard address.
func TestWildcardPlainConn(t *testing.T) {
	b, recv, port := openWildcard(t, func(network, address string) (net.PacketConn, error) {
		s, err := listenUDP(network, address)
		return plainConn{s}, err
	}, "0.0.0.0")
	if ep := exchange(t, b, recv, netip.AddrPortFrom(loopback, port), nil); ep.SrcIP() != netip.IPv4Unspecified() {
		t.Fatalf("source %v", ep.SrcIP())
	}
}
