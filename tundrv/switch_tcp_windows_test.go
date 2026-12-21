//go:build windows && integration

package tundrv

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx/pkt"
)

// The Windows TCP socket reaches a peer implemented on the packet side
// of this Wintun. There is no second system interface or listener.
func windowsTestTCP(t *testing.T, d *dev, local, remote netip.Addr, done chan<- error) net.Conn {
	t.Helper()
	peer := netip.AddrPortFrom(remote, 39217)
	go func() { done <- echoWindowsTCP(d, local, peer) }()
	dialer := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: local.AsSlice()},
		Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			err := raw.Control(func(fd uintptr) {
				const ipv6UnicastIF = 31
				bindErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIF, d.Index())
			})
			return errors.Join(err, bindErr)
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp6", peer.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	return conn
}

func checkWindowsTCP(t *testing.T, conn net.Conn, value byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{value}); err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != value {
		t.Fatalf("existing TCP stream: got %v, want %v: %v", got[0], value, err)
	}
}

// echoWindowsTCP answers a SYN and echoes one-byte requests. Every request
// starts after the previous echo has reached the client, so the only
// outstanding data segment is the current test byte.
func echoWindowsTCP(d *dev, local netip.Addr, peer netip.AddrPort) error {
	const fin, syn, rst, psh, ack = 1, 2, 4, 8, 16
	const isn = 4235
	var clientPort uint16
	var received uint32
	sent := uint32(isn)
	var lastReply []byte
	buf := make([]byte, maxPacket)
	for {
		n, err := d.Read(buf)
		if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		ip, ok := pkt.ParseIP(buf[:n])
		if !ok || ip.Proto != pkt.ProtoTCP || ip.Src != local || ip.Dst != peer.Addr() || n < 60 {
			continue
		}
		seg := buf[40:n]
		srcPort := binary.BigEndian.Uint16(seg)
		if binary.BigEndian.Uint16(seg[2:4]) != peer.Port() || clientPort != 0 && srcPort != clientPort {
			continue
		}
		header := int(seg[12]>>4) * 4
		if header < 20 || header > len(seg) {
			return errors.New("invalid TCP header from the test socket")
		}
		flags := seg[13]
		seq := binary.BigEndian.Uint32(seg[4:8])
		switch {
		case flags&syn != 0 && clientPort == 0:
			clientPort, received = srcPort, seq+1
			lastReply = windowsTCPReply(peer, local, clientPort, sent, received, syn|ack, nil)
			sent++
		case flags&(fin|rst) != 0:
			return nil
		case clientPort == 0 || len(seg) == header:
			continue
		case seq == received && len(seg[header:]) == 1:
			received++
			lastReply = windowsTCPReply(peer, local, clientPort, sent, received, psh|ack, seg[header:])
			sent++
		case seq != received-1:
			return errors.New("unexpected sequence or payload on the test TCP socket")
		}
		if _, err := d.Write(lastReply); err != nil {
			if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func windowsTCPReply(peer netip.AddrPort, local netip.Addr, clientPort uint16, seq, next uint32, flags byte, data []byte) []byte {
	seg := make([]byte, 20+len(data))
	binary.BigEndian.PutUint16(seg, peer.Port())
	binary.BigEndian.PutUint16(seg[2:], clientPort)
	binary.BigEndian.PutUint32(seg[4:], seq)
	binary.BigEndian.PutUint32(seg[8:], next)
	seg[12], seg[13] = 5<<4, flags
	binary.BigEndian.PutUint16(seg[14:], 4096)
	copy(seg[20:], data)
	sum := pkt.Pseudo6(peer.Addr(), local, pkt.ProtoTCP, len(seg))
	binary.BigEndian.PutUint16(seg[16:], pkt.Checksum(seg, sum))
	return pkt.IPv6Packet(peer.Addr(), local, pkt.ProtoTCP, seg)
}
