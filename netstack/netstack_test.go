package netstack

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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
			synctest.Test(t, func(t *testing.T) {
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
				checkNotifier(t, c)
				checkNotifier(t, peer)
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
				checkNotifier(t, client)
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
		t.Run(map[bool]string{true: "accept", false: "refuse"}[accept], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				src := netip.MustParsePrefix("192.0.2.1/24")
				dst := netip.MustParseAddrPort("198.51.100.9:8080")
				a := openStack(t, Config{Addrs: []netip.Prefix{src}})
				seen := make(chan *TCPRequest, 1)
				accepted := make(chan net.Conn, 1)
				decide := make(chan struct{})
				b := openStack(t, Config{OnTCP: func(r *TCPRequest) {
					seen <- r
					<-decide
					if !accept {
						if err := r.Refuse(true); err != nil {
							t.Error(err)
						}
						return
					}
					c, err := r.Accept()
					if err != nil {
						t.Error(err)
					}
					accepted <- c
				}})
				result := startDial(t, a, dst)
				syn := readPacket(t, a)
				for range 4 {
					inject(t, b, syn)
				}
				synctest.Wait()
				if b.link.NumQueued() != 0 || len(seen) != 1 {
					t.Fatalf("before decision: packets=%d requests=%d", b.link.NumQueued(), len(seen))
				}
				r := <-seen
				if r.Flow.Dst != dst || r.Flow.Src.Addr() != src.Addr() || !bytes.Equal(r.Packet, syn) {
					t.Fatalf("wrong opening %v %x", r.Flow, r.Packet)
				}
				clear(syn)
				if r.Packet[0] != 0x45 {
					t.Fatal("packet aliases Write")
				}
				connectStacks(t, a, b)
				close(decide)
				res := <-result
				if !accept {
					if res.conn != nil || res.err == nil {
						t.Fatalf("refusal returned %+v", res)
					}
				} else {
					if res.err != nil {
						t.Fatal(res.err)
					}
					peer := <-accepted
					defer func() { _ = peer.Close(); _ = res.conn.Close() }()
					checkNotifier(t, peer)
					for _, pair := range [][2]net.Conn{{res.conn, peer}, {peer, res.conn}} {
						dstReader := pair[1].(readNotifier)
						ready := make(chan struct{}, 1)
						stop := dstReader.NotifyReadable(func() { ready <- struct{}{} })
						if _, err := pair[0].Write([]byte("stream")); err != nil {
							t.Fatal(err)
						}
						<-ready
						buf := make([]byte, 32)
						if n, err := dstReader.TryRead(buf); err != nil || string(buf[:n]) != "stream" || stop() {
							t.Fatalf("notified read: %d %v", n, err)
						}
						dstReader.NotifyReadable(func() { ready <- struct{}{} })
						if err := pair[0].(interface{ CloseWrite() error }).CloseWrite(); err != nil {
							t.Fatal(err)
						}
						<-ready
						if _, err := dstReader.TryRead(buf); err != io.EOF {
							t.Fatalf("half close: %v", err)
						}
					}
				}
				checkDone(t, r)
			})
		})
	}
}

type dialResult struct {
	conn net.Conn
	err  error
}

func startDial(t *testing.T, s *Stack, dst netip.AddrPort) <-chan dialResult {
	t.Helper()
	ch := make(chan dialResult, 1)
	go func() { c, err := s.DialContext(t.Context(), "tcp", dst.String()); ch <- dialResult{c, err} }()
	return ch
}

func readPacket(t *testing.T, s *Stack) []byte {
	t.Helper()
	buf := make([]byte, s.MTU())
	n, err := s.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func inject(t *testing.T, s *Stack, p []byte) {
	t.Helper()
	if _, err := s.Write(p); err != nil {
		t.Fatal(err)
	}
}

func checkDone(t *testing.T, r *TCPRequest) {
	t.Helper()
	if r.Context().Err() == nil {
		t.Error("request still active")
	}
	if c, err := r.Accept(); c != nil || !errors.Is(err, ErrRequestDone) {
		t.Errorf("late accept = %v %v", c, err)
	}
	if err := r.Refuse(true); !errors.Is(err, ErrRequestDone) {
		t.Errorf("late refusal = %v", err)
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
	for _, cfg := range []Config{{MTU: -1}} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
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
		SrcAddr: src, DstAddr: dst,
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
		ip.SourceAddress() != dst || ip.DestinationAddress() != src {
		t.Fatalf("invalid echo reply %x", p)
	}
}

func TestCloseWithPendingTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(42, 0))
		local := netip.MustParsePrefix("192.0.2.1/24")
		peer := netip.MustParseAddrPort("198.51.100.2:8080")
		a := openStack(t, Config{Clock: clock, Addrs: []netip.Prefix{local}})
		b := openStack(t, Config{Clock: clock, OnTCP: func(r *TCPRequest) {
			if c, err := r.Accept(); err == nil {
				_ = c.Close()
				t.Error("incomplete handshake succeeded")
			}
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
			synctest.Test(t, func(t *testing.T) {
				src := netip.MustParsePrefix(pair[0])
				// The requested destination is not assigned to the receiving stack.
				dst := netip.MustParseAddrPort(pair[1])
				seen := make(chan *UDPRequest, 1)
				a := openStack(t, Config{Addrs: []netip.Prefix{src}})
				b := openStack(t, Config{OnUDP: func(r *UDPRequest) bool { seen <- r; return true }})
				client, err := a.DialContext(t.Context(), "udp", dst.String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = client.Close() }()
				checkNotifier(t, client)
				if _, err = client.Write([]byte("datagram")); err != nil {
					t.Fatal(err)
				}
				packet := readPacket(t, a)
				inject(t, b, packet)
				r := <-seen
				defer func() { _ = r.Conn.Close() }()
				if r.Flow.Dst != dst || r.Flow.Src != netip.MustParseAddrPort(client.LocalAddr().String()) || !bytes.Equal(packet, r.Packet) {
					t.Fatalf("unexpected UDP request %v %x", r.Flow, r.Packet)
				}
				clear(packet)
				checkNotifier(t, r.Conn)
				notify := r.Conn.(readNotifier)
				ready := make(chan struct{}, 1)
				stop := notify.NotifyReadable(func() { ready <- struct{}{} })
				<-ready
				var p [64]byte
				n, err := notify.TryRead(p[:])
				if err != nil || string(p[:n]) != "datagram" || stop() {
					t.Fatalf("queued read = %q, %v", p[:n], err)
				}
				if _, err = r.Conn.Write(p[:n]); err != nil {
					t.Fatal(err)
				}
				inject(t, a, readPacket(t, b))
				n, err = client.Read(p[:])
				if err != nil || string(p[:n]) != "datagram" {
					t.Fatalf("Read = %q, %v", p[:n], err)
				}
			})
		})
	}
}

type readNotifier interface {
	TryRead(p []byte) (int, error)
	NotifyReadable(f func()) func() bool
}

func checkNotifier(t *testing.T, c net.Conn) {
	t.Helper()
	if _, ok := c.(readNotifier); !ok {
		t.Errorf("%T does not implement readNotifier", c)
	}
}

func TestPendingTCP(t *testing.T) {
	for _, action := range []string{"abort", "close", "return", "timeout", "drop", "race"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := timeshim.NewFake(time.Unix(42, 0))
				src := netip.MustParsePrefix("192.0.2.1/24")
				dst := netip.MustParseAddrPort("198.51.100.9:8080")
				a := openStack(t, Config{Clock: clk, Addrs: []netip.Prefix{src}})
				seen := make(chan *TCPRequest, 2)
				dialer := openStack(t, Config{Clock: clk, Addrs: []netip.Prefix{src}})
				canceled := make(chan error, 2)
				b := openStack(t, Config{Clock: clk, MaxPendingTCP: 1, TCPRequestTimeout: time.Minute, OnTCP: func(r *TCPRequest) {
					seen <- r
					if action == "abort" || action == "close" {
						_, err := dialer.DialContext(r.Context(), "tcp", r.Flow.Dst.String())
						canceled <- err
					} else if action != "return" {
						<-r.Context().Done()
					}
				}})
				_ = startDial(t, a, dst)
				syn := readPacket(t, a)
				inject(t, b, syn)
				r := <-seen
				if action != "return" {
					_ = startDial(t, a, netip.AddrPortFrom(dst.Addr(), 8081))
					second := readPacket(t, a)
					inject(t, b, second)
					synctest.Wait()
					if len(seen) != 0 || b.link.NumQueued() != 0 {
						t.Fatal("overflow not dropped")
					}
					switch action {
					case "abort":
						ip := header.IPv4(syn)
						seg := header.TCP(ip.Payload())
						seg.SetFlags(uint8(header.TCPFlagRst))
						seq := seg.SequenceNumber() + 1
						seg.SetSequenceNumber(seq - 100)
						seg.SetChecksum(0)
						seg.SetChecksum(^seg.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))))
						inject(t, b, syn)
						if r.Context().Err() != nil {
							t.Fatal("stale reset canceled dial")
						}
						seg.SetSequenceNumber(seq)
						seg.SetChecksum(0)
						seg.SetChecksum(^seg.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))))
						seg.SetChecksum(seg.Checksum() ^ 1)
						inject(t, b, syn)
						if r.Context().Err() != nil {
							t.Fatal("bad checksum aborted dial")
						}
						seg.SetChecksum(seg.Checksum() ^ 1)
						inject(t, b, syn)
					case "close":
						_ = b.Close()
					case "timeout":
						clk.Advance(time.Minute)
					case "drop":
						if err := r.Refuse(false); err != nil {
							t.Fatal(err)
						}
					case "race":
						ch := make(chan error, 2)
						for range 2 {
							go func() { ch <- r.Refuse(false) }()
						}
						x, y := <-ch, <-ch
						if x != nil {
							x, y = y, x
						}
						if x != nil || !errors.Is(y, ErrRequestDone) {
							t.Errorf("concurrent refusals: %v %v", x, y)
						}
					}
					synctest.Wait()
					if action == "abort" || action == "close" {
						if err := <-canceled; !errors.Is(err, context.Canceled) {
							t.Fatalf("pending dial = %v", err)
						}
					}
					if action != "close" {
						inject(t, b, second)
						synctest.Wait()
						if len(seen) != 1 {
							t.Fatal("slot not released")
						}
					}
				}
				synctest.Wait()
				checkDone(t, r)
				if b.link.NumQueued() != 0 {
					t.Fatal("unexpected response")
				}
			})
		})
	}
}

func TestNotifyReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openStack(t, Config{Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}})
		c, err := s.DialContext(t.Context(), "udp", "192.0.2.2:53")
		if err != nil {
			t.Fatal(err)
		}
		n := c.(readNotifier)
		var wb interface{ WouldBlock() bool }
		buf := make([]byte, 32)
		if _, err := n.TryRead(buf); !errors.As(err, &wb) || !wb.WouldBlock() {
			t.Fatal(err)
		}
		ch := make(chan struct{}, 2)
		notify := func() { ch <- struct{}{} }
		stop := n.NotifyReadable(notify)
		if !stop() || stop() {
			t.Fatal("stop not idempotent")
		}
		stop = n.NotifyReadable(notify)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		<-ch
		if _, err := n.TryRead(buf); !errors.Is(err, os.ErrDeadlineExceeded) || stop() {
			t.Fatalf("deadline: %v", err)
		}
		_ = c.SetReadDeadline(time.Time{})
		n.NotifyReadable(notify)
		_ = c.Close()
		synctest.Wait()
		if len(ch) != 1 {
			t.Fatalf("close notifications %d", len(ch))
		}
	})
}

func TestTargetDialFailure(t *testing.T) {
	for _, timeout := range []bool{true, false} {
		t.Run(map[bool]string{true: "timeout", false: "refusal"}[timeout], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local := netip.MustParsePrefix("192.0.2.1/24")
				remote := netip.MustParsePrefix("192.0.2.2/24")
				dst := netip.AddrPortFrom(remote.Addr(), 80)
				client := openStack(t, Config{Addrs: []netip.Prefix{local}})
				dialer := openStack(t, Config{Addrs: []netip.Prefix{local}})
				if !timeout {
					connectStacks(t, dialer, openStack(t, Config{Addrs: []netip.Prefix{remote}}))
				}
				failed := make(chan error, 1)
				proxy := openStack(t, Config{OnTCP: func(r *TCPRequest) {
					ctx, cancel := context.WithTimeout(r.Context(), time.Second)
					defer cancel()
					target, err := dialer.DialContext(ctx, "tcp", r.Flow.Dst.String())
					if target != nil {
						_ = target.Close()
						t.Error("unexpected target connection")
					}
					failed <- err
					if err := r.Refuse(!timeout); err != nil {
						t.Error(err)
					}
				}})
				dial := startDial(t, client, dst)
				inject(t, proxy, readPacket(t, client))
				if err := <-failed; err == nil || errors.Is(err, context.DeadlineExceeded) != timeout {
					t.Fatalf("target dial: %v", err)
				}
				synctest.Wait()
				if timeout {
					if proxy.link.NumQueued() != 0 {
						t.Fatal("silent refusal sent a packet")
					}
					_ = client.Close()
				} else {
					reply := readPacket(t, proxy)
					if !header.TCP(header.IPv4(reply).Payload()).Flags().Contains(header.TCPFlagRst) {
						t.Fatal("expected reset")
					}
					inject(t, client, reply)
				}
				if res := <-dial; res.conn != nil || res.err == nil {
					t.Fatalf("client connected: %v", res)
				}
			})
		})
	}
}

func TestForwardCloseReadAndAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := openStack(t, Config{Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}})
		accepted := make(chan net.Conn, 1)
		b := openStack(t, Config{OnTCP: func(r *TCPRequest) {
			c, err := r.Accept()
			if err != nil {
				t.Error(err)
			}
			accepted <- c
		}})
		connectStacks(t, a, b)
		client, err := a.DialContext(t.Context(), "tcp", "198.51.100.9:8080")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		peer := <-accepted
		defer func() { _ = peer.Close() }()
		if err := peer.(interface{ CloseRead() error }).CloseRead(); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Error(err)
		} else {
			checkStream(t, peer, client)
		}
		abort, ok := peer.(interface{ Abort(cause error) })
		if !ok {
			t.Fatal("missing Abort")
		}
		abort.Abort(io.ErrUnexpectedEOF)
		_ = peer.Close()
		if _, err := client.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("peer read = %v", err)
		}
		if err := peer.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	})
}

type blockedWriter struct{ tcpip.Endpoint }

func (blockedWriter) Write(tcpip.Payloader, tcpip.WriteOptions) (int64, tcpip.Error) {
	return 0, &tcpip.ErrWouldBlock{}
}

type shiftedClock struct {
	*timeshim.Fake
	offset time.Duration
}

func (c *shiftedClock) Now() time.Time { return c.Fake.Now().Add(c.offset) }

func TestClockDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &shiftedClock{Fake: timeshim.NewFake(time.Unix(42, 0))}
		s := openStack(t, Config{Clock: clock, Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}})
		c, err := s.DialContext(t.Context(), "udp", "192.0.2.2:53")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		ready := make(chan struct{}, 1)
		c.(readNotifier).NotifyReadable(func() { ready <- struct{}{} })
		if err := c.SetDeadline(clock.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("before")); err != nil {
			t.Error(err)
		}
		// Model backpressure independently of the endpoint's send buffer size.
		uc := c.(*udpConn)
		uc.ep = blockedWriter{uc.ep}
		blocked := make(chan error, 2)
		go func() { _, err := c.Write([]byte("blocked")); blocked <- err }()
		go func() { _, err := c.Read(make([]byte, 1)); blocked <- err }()
		synctest.Wait()
		clock.offset = -time.Second
		clock.Advance(2 * time.Second)
		synctest.Wait()
		if len(ready) != 0 || len(blocked) != 0 {
			t.Fatal("early deadline")
		}
		clock.Advance(time.Second)
		synctest.Wait()
		if len(ready) != 1 {
			t.Error("timer was not rearmed")
		}
		if len(blocked) != 2 {
			t.Fatal("deadline did not wake both operations")
		}
		for range 2 {
			if err := <-blocked; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("blocked operation: %v", err)
			}
		}
		if _, err := c.Write([]byte("after")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("write after expiry = %v", err)
		}
	})
}

func TestHandshakeBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(42, 0))
		a := openStack(t, Config{Clock: clk, Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}})
		result := make(chan error, 2)
		b := openStack(t, Config{Clock: clk, MaxPendingTCP: 1, TCPRequestTimeout: -1, OnTCP: func(r *TCPRequest) {
			c, err := r.Accept()
			if c != nil {
				_ = c.Close()
			}
			result <- err
		}})
		dst := netip.MustParseAddrPort("198.51.100.9:8080")
		_ = startDial(t, a, dst)
		syn := readPacket(t, a)
		inject(t, b, syn)
		_ = readPacket(t, b)
		inject(t, b, syn)
		_ = startDial(t, a, netip.AddrPortFrom(dst.Addr(), 8081))
		second := readPacket(t, a)
		inject(t, b, second)
		if st := b.Stats(); st.TCPPendingDrops != 1 || st.TCPPending != 1 {
			t.Fatalf("at limit: %+v", st)
		}
		// The transport doubles the interval up to the last 64-second wait.
		for delay := time.Second; delay <= 32*time.Second; delay *= 2 {
			clk.Advance(delay)
			synctest.Wait()
		}
		clk.Advance(64*time.Second - time.Nanosecond)
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("early handshake expiry")
		}
		clk.Advance(time.Nanosecond)
		synctest.Wait()
		if len(result) != 1 || <-result == nil || b.Stats().TCPPending != 0 {
			t.Fatal("silent handshake did not expire")
		}
		inject(t, b, second)
		if st := b.Stats(); st.TCPPending != 1 || st.TCPPendingDrops != 1 {
			t.Fatalf("after expiry: %+v", st)
		}
	})
}

func TestUnlimitedTCPRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(42, 0))
		a := openStack(t, Config{Clock: clk, Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}})
		seen := make(chan *TCPRequest, 2)
		b := openStack(t, Config{Clock: clk, MaxPendingTCP: -1, TCPRequestTimeout: -1, OnTCP: func(r *TCPRequest) { seen <- r; <-r.Context().Done() }})
		dst := netip.MustParseAddrPort("198.51.100.9:8080")
		for i := range 2 {
			_ = startDial(t, a, netip.AddrPortFrom(dst.Addr(), dst.Port()+uint16(i)))
			inject(t, b, readPacket(t, a))
		}
		synctest.Wait()
		clk.Advance(time.Hour)
		synctest.Wait()
		if st := b.Stats(); st.TCPPending != 2 || st.TCPPendingDrops != 0 {
			t.Fatalf("unlimited: %+v", st)
		}
		for range 2 {
			r := <-seen
			if _, ok := r.Context().Deadline(); ok {
				t.Error("unexpected deadline")
			}
			if err := r.Refuse(false); err != nil {
				t.Error(err)
			}
		}
	})
}
