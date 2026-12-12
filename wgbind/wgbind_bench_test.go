package wgbind

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/conn"
)

// Each iteration transfers the same 128 datagrams even when BatchSize is
// one. Include the peer's (always batched) I/O and drain the whole burst
// before sending another so the benchmark cannot run ahead and count drops.
func BenchmarkBind(b *testing.B) {
	b.Run("Send", func(b *testing.B) { benchmarkBind(b, true) })
	b.Run("Receive", func(b *testing.B) { benchmarkBind(b, false) })
}

func benchmarkBind(b *testing.B, send bool) {
	b.Helper()
	const (
		payload = 1420
		burst   = conn.IdealBatchSize
	)
	listen := func(network, address string) (net.PacketConn, error) {
		s, err := net.ListenPacket(network, address)
		if err != nil {
			return nil, err
		}
		if err := s.(*net.UDPConn).SetReadBuffer(1 << 20); err != nil {
			_ = s.Close()
			return nil, err
		}
		return s, nil
	}
	bind, err := New(listen, loopback)
	if err != nil {
		b.Fatal(err)
	}
	recv, port, err := bind.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = bind.Close() }()
	s, err := listen("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	peer := ipv4.NewPacketConn(s)
	ep, err := bind.ParseEndpoint(s.LocalAddr().String())
	if err != nil {
		b.Fatal(err)
	}
	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port))
	msgs := make([]ipv4.Message, burst)
	batch := bind.BatchSize()
	packets := make([][]byte, batch)
	sizes := make([]int, batch)
	eps := make([]conn.Endpoint, batch)
	for i := range msgs {
		msgs[i] = ipv4.Message{Buffers: [][]byte{make([]byte, payload)}, Addr: dst}
	}
	for i := range packets {
		packets[i] = make([]byte, 65535)
		if send {
			packets[i] = packets[i][:payload]
		}
	}

	b.SetBytes(burst * payload)
	b.ReportAllocs()
	for b.Loop() {
		if send {
			for i := 0; i < burst; i += batch {
				if err := bind.Send(packets[:min(batch, burst-i)], ep); err != nil {
					b.Fatal(err)
				}
			}
			for i := 0; i < burst; {
				n, err := peer.ReadBatch(msgs[i:], 0)
				if err != nil {
					b.Fatal(err)
				}
				i += n
			}
		} else {
			for i := 0; i < burst; {
				n, err := peer.WriteBatch(msgs[i:], 0)
				if err != nil {
					b.Fatal(err)
				}
				i += n
			}
			for i := 0; i < burst; {
				n, err := recv[0](packets[:min(batch, burst-i)], sizes, eps)
				if err != nil {
					b.Fatal(err)
				}
				i += n
			}
		}
	}
}
