package netstack

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func openStack(t *testing.T, c Config) *Stack {
	t.Helper()
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func connectStacks(t *testing.T, a, b *Stack) {
	t.Helper()
	done := make(chan struct{}, 2)
	pump := func(src, dst *Stack) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, src.MTU())
		for {
			n, err := src.Read(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = dst.Write(buf[:n]); err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
		}
	}
	go pump(a, b)
	go pump(b, a)
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
		<-done
		<-done
	})
}

func TestStackTransport(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1/24", "192.0.2.2/24"}, {"2001:db8::1/64", "2001:db8::2/64"}} {
		t.Run(pair[0], func(t *testing.T) {
			a := openStack(t, Config{Addrs: []netip.Prefix{netip.MustParsePrefix(pair[0])}})
			local := netip.MustParsePrefix(pair[1])
			b := openStack(t, Config{Addrs: []netip.Prefix{local}})
			connectStacks(t, a, b)
			dst := netip.AddrPortFrom(local.Addr(), 12345)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			l, err := b.ListenTCP(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			c, err := a.DialContext(ctx, "tcp", dst.String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			peer, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = peer.Close() }()
			checkStream(t, c, peer)
			checkStream(t, peer, c)

			udp, err := b.ListenUDP(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = udp.Close() }()
			client, err := a.DialContext(ctx, "udp", dst.String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			if _, err = client.Write([]byte("datagram")); err != nil {
				t.Fatal(err)
			}
			var p [64]byte
			n, addr, err := udp.ReadFrom(p[:])
			if err != nil || string(p[:n]) != "datagram" {
				t.Fatalf("ReadFrom = %q, %v", p[:n], err)
			}
			if _, err := udp.WriteTo(p[:n], addr); err != nil {
				t.Fatal(err)
			}
			n, err = client.Read(p[:])
			if err != nil || string(p[:n]) != "datagram" {
				t.Fatalf("Read = %q, %v", p[:n], err)
			}
		})
	}
}

func checkStream(t *testing.T, from, to net.Conn) {
	t.Helper()
	data := []byte("TCP stream")
	if _, err := from.Write(data); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(data))
	if _, err := io.ReadFull(to, buf); err != nil || !bytes.Equal(buf, data) {
		t.Fatalf("stream = %q, %v", buf, err)
	}
}

func TestForwardTCP(t *testing.T) {
	for _, accept := range []bool{true, false} {
		t.Run(map[bool]string{true: "accept", false: "reset"}[accept], func(t *testing.T) {
			type result struct {
				conn net.Conn
				flow Flow
			}
			seen := make(chan result, 1)
			src := netip.MustParsePrefix("192.0.2.1/24")
			// The requested destination is not assigned to the receiving stack.
			dst := netip.MustParseAddrPort("198.51.100.9:8080")
			a := openStack(t, Config{Addrs: []netip.Prefix{src}})
			b := openStack(t, Config{OnTCP: func(flow Flow, conn net.Conn) bool {
				seen <- result{conn: conn, flow: flow}
				return accept
			}})
			connectStacks(t, a, b)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, dialErr := a.DialContext(ctx, "tcp4", dst.String())
			if dialErr != nil && accept {
				t.Fatal(dialErr)
			}
			var got result
			select {
			case got = <-seen:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if got.flow.Dst != dst || got.flow.Src.Addr() != src.Addr() || got.flow.Src.Port() == 0 {
				t.Fatalf("unexpected flow %v", got.flow)
			}
			if client != nil {
				defer func() { _ = client.Close() }()
				if got.flow.Src != netip.MustParseAddrPort(client.LocalAddr().String()) {
					t.Fatalf("unexpected source %v", got.flow.Src)
				}
			}
			if accept {
				defer func() { _ = got.conn.Close() }()
				checkStream(t, got.conn, client)
				return
			}
			resetErr := dialErr
			if client != nil {
				var p [1]byte
				_, resetErr = client.Read(p[:])
			}
			if resetErr == nil || !strings.Contains(resetErr.Error(), "connection reset by peer") {
				t.Fatalf("expected a reset, got %v", resetErr)
			}
		})
	}
}

func TestStackClockAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(42, 0))
		c := stackClock{Clock: clk, epoch: clk.Now()}
		start := c.NowMonotonic()
		fired := make(chan struct{}, 1)
		tm := c.AfterFunc(time.Second, func() { fired <- struct{}{} })
		clk.Advance(time.Second - time.Nanosecond)
		synctest.Wait()
		if len(fired) != 0 {
			t.Fatal("timer fired early")
		}
		clk.Advance(time.Nanosecond)
		<-fired
		if elapsed := c.NowMonotonic().Sub(start); elapsed != time.Second {
			t.Fatalf("monotonic elapsed = %v", elapsed)
		}
		tm.Reset(time.Second)
		if !tm.Stop() {
			t.Fatal("timer was not reset")
		}
	})
	ok, why := Supported()
	if !ok || why != "" {
		t.Fatalf("Supported = %t, %q", ok, why)
	}
	if _, err := New(Config{MTU: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	var d tunx.Device = openStack(t, Config{QueueSize: 2})
	if d.Layer() != tunx.L3 || d.MAC() != nil || d.MTU() != 1500 {
		t.Fatal("unexpected device properties")
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.Read(make([]byte, d.MTU()))
		done <- err
	}()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after Close = %v", err)
	}
	if _, err := d.Write([]byte{0x45}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v", err)
	}
}

func TestICMPEcho(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.2")
	dst := netip.MustParseAddr("192.0.2.1")
	s := openStack(t, Config{Addrs: []netip.Prefix{netip.PrefixFrom(dst, 24)}})
	p := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+3)
	ip := header.IPv4(p)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber),
		SrcAddr: tcpAddress(src), DstAddr: tcpAddress(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(ip.Payload())
	icmp.SetType(header.ICMPv4Echo)
	copy(icmp.Payload(), "abc")
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	if n, err := s.Write(p); n != len(p) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	n, err := s.Read(p)
	if err != nil || n != len(p) {
		t.Fatalf("Read = %d, %v", n, err)
	}
	if icmp.Type() != header.ICMPv4EchoReply || string(icmp.Payload()) != "abc" ||
		ip.SourceAddress() != tcpAddress(dst) || ip.DestinationAddress() != tcpAddress(src) {
		t.Fatalf("invalid echo reply %x", p)
	}
}

func tcpAddress(a netip.Addr) tcpip.Address { return tcpip.AddrFromSlice(a.AsSlice()) }

func TestCloseWithPendingTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(42, 0))
		local := netip.MustParsePrefix("192.0.2.1/24")
		peer := netip.MustParseAddrPort("198.51.100.2:8080")
		a := openStack(t, Config{Clock: clock, Addrs: []netip.Prefix{local}})
		b := openStack(t, Config{Clock: clock, OnTCP: func(Flow, net.Conn) bool {
			t.Error("incomplete handshake reached callback")
			return false
		}})
		result := make(chan error, 1)
		go func() {
			c, err := a.DialContext(t.Context(), "tcp", peer.String())
			if err == nil {
				_ = c.Close()
			}
			result <- err
		}()
		buf := make([]byte, a.MTU())
		n, err := a.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Write(buf[:n]); err != nil {
			t.Fatal(err)
		}
		// Receiving SYN-ACK confirms the passive endpoint is registered.
		if _, err := b.Read(buf); err != nil {
			t.Fatal(err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err == nil {
			t.Fatal("pending dial did not fail on close")
		}
	})
}

func TestForwardUDP(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1/24", "198.51.100.9:53"}, {"2001:db8::1/64", "[2001:db8:1::9]:53"}} {
		t.Run(pair[0], func(t *testing.T) {
			src := netip.MustParsePrefix(pair[0])
			// The requested destination is not assigned to the receiving stack.
			dst := netip.MustParseAddrPort(pair[1])
			seen := make(chan Flow, 1)
			a := openStack(t, Config{Addrs: []netip.Prefix{src}})
			b := openStack(t, Config{OnUDP: func(flow Flow, conn net.Conn) bool {
				seen <- flow
				go func() {
					defer func() { _ = conn.Close() }()
					var p [64]byte
					n, err := conn.Read(p[:])
					if err == nil {
						_, _ = conn.Write(p[:n])
					}
				}()
				return true
			}})
			connectStacks(t, a, b)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, err := a.DialContext(ctx, "udp", dst.String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			if _, err = client.Write([]byte("datagram")); err != nil {
				t.Fatal(err)
			}
			select {
			case flow := <-seen:
				if flow.Dst != dst || flow.Src != netip.MustParseAddrPort(client.LocalAddr().String()) {
					t.Fatalf("unexpected flow %v", flow)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
			var p [64]byte
			n, err := client.Read(p[:])
			if err != nil || string(p[:n]) != "datagram" {
				t.Fatalf("Read = %q, %v", p[:n], err)
			}
		})
	}
}
