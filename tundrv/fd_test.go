//go:build darwin || freebsd || linux || openbsd

package tundrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// A datagram socket preserves the same one-packet-per-read boundary as TUN
// and lets the peer inspect the native header without network privileges.
func TestOpenTUNFD(t *testing.T) {
	for _, tc := range []struct {
		name string
		info bool
	}{{"raw", false}, {"packet-info", true}} {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(fd[1]) })
			var op tunx.TUNFDOpener = new(Driver)
			if _, err = op.OpenTUNFD(fd[0], tunx.TunConfig{}, tunx.FDOptions{PacketInfo: tc.info}); err == nil {
				t.Fatal("accepted invalid MTU")
			}
			d, err := op.OpenTUNFD(fd[0], tunx.TunConfig{Name: "supplied", MTU: 1300}, tunx.FDOptions{PacketInfo: tc.info})
			if err != nil {
				_ = unix.Close(fd[0])
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if _, ok := d.(tunx.Configurable); ok {
				t.Fatal("supplied device claims configuration")
			}
			if _, ok := d.(tunx.RouteOwner); ok {
				t.Fatal("supplied device claims route ownership")
			}
			if d.Layer() != tunx.L3 || d.MAC() != nil || d.MTU() != 1300 {
				t.Fatal("incorrect device properties")
			}
			for _, b := range [][]byte{{0x45, 1, 2}, {0x60, 3, 4}} {
				wire := b
				if tc.info {
					proto := uint32(packetIPv4)
					if b[0] == 0x60 {
						proto = packetIPv6
					}
					wire = append(binary.BigEndian.AppendUint32(nil, proto), b...)
				}
				if n, e := d.Write(b); n != len(b) || e != nil {
					t.Fatalf("Write = %d, %v", n, e)
				}
				var buf [16]byte
				n, e := unix.Read(fd[1], buf[:])
				if e != nil || !bytes.Equal(buf[:n], wire) {
					t.Fatalf("wire = %x, %v; want %x", buf[:n], e, wire)
				}
				if _, e = unix.Write(fd[1], wire); e != nil {
					t.Fatal(e)
				}
				if n, e = d.Read(buf[:1]); n != 0 || !errors.Is(e, io.ErrShortBuffer) {
					t.Fatalf("short Read = %d, %v", n, e)
				}
				if _, e = unix.Write(fd[1], wire); e != nil {
					t.Fatal(e)
				}
				n, e = d.Read(buf[:])
				if e != nil || !bytes.Equal(buf[:n], b) {
					t.Fatalf("Read = %x, %v; want %x", buf[:n], e, b)
				}
			}
			batch, ok := d.(tunx.BatchDevice)
			if !ok || batch.BatchSize() != 1 || batch.Offload() != (tunx.Offload{}) {
				t.Fatal("incorrect inherited device batching capabilities")
			}
			exerciseFDBatch(t, batch, fd[1], tc.info)
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() { close(started); _, err := d.Read(make([]byte, 1)); done <- err }()
			<-started
			if err = d.Close(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, os.ErrClosed) {
				t.Fatalf("read on close: %v", err)
			}
			if _, err = unix.FcntlInt(uintptr(fd[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatalf("fd after Close: %v", err)
			}
		})
	}
}

func exerciseFDBatch(t *testing.T, batch tunx.BatchDevice, peer int, info bool) {
	t.Helper()
	const head = tunx.Headroom
	small := []byte{0x45, 1, 2}
	v6 := []byte{0x60, 3, 4, 5}
	// The default Unix datagram limit on BSD and macOS can be smaller
	// than the TUN packet limit.
	if runtime.GOOS == "linux" {
		v6 = bytes.Repeat([]byte{0x60}, maxPacket)
	}
	bufs := [][]byte{
		append(make([]byte, head), small...),
		append(make([]byte, head), v6...),
	}
	wire := func(packet []byte, proto uint32) []byte {
		if info {
			return append(binary.BigEndian.AppendUint32(nil, proto), packet...)
		}
		return packet
	}
	writePeer := func(packet []byte) {
		t.Helper()
		if n, err := unix.Write(peer, packet); n != len(packet) || err != nil {
			t.Fatalf("peer write = %d, %v, want %d bytes", n, err, len(packet))
		}
	}
	raw := make([]byte, maxPacket+5)
	readPeer := func(want []byte) {
		t.Helper()
		n, _, err := unix.Recvfrom(peer, raw, unix.MSG_DONTWAIT)
		if err != nil || n != len(want) || !bytes.Equal(raw[:n], want) {
			t.Fatalf("peer read = %d, %v, want %d matching bytes", n, err, len(want))
		}
	}
	requireEmptyPeer := func() {
		t.Helper()
		if n, _, err := unix.Recvfrom(peer, raw, unix.MSG_DONTWAIT); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("peer read after write error = %d, %v, want EAGAIN", n, err)
		}
	}

	if n, err := batch.WriteBatch(bufs, head); n != len(bufs) || err != nil {
		t.Fatalf("WriteBatch = %d, %v, want %d packets", n, err, len(bufs))
	}
	packets := [][]byte{small, v6}
	for i, proto := range []uint32{packetIPv4, packetIPv6} {
		expected := wire(packets[i], proto)
		readPeer(expected)
		writePeer(expected)
	}
	dst := [][]byte{make([]byte, head+maxPacket+1), make([]byte, head+1)}
	sizes := make([]int, len(dst))
	for _, packet := range packets {
		n, err := batch.ReadBatch(dst, sizes, head)
		if n != 1 || err != nil || sizes[0] != len(packet) || !bytes.Equal(dst[0][head:head+sizes[0]], packet) {
			t.Fatalf("ReadBatch = %d, %v, size %d, want one matching %d-byte packet", n, err, sizes[0], len(packet))
		}
	}

	if info {
		invalid := make([]byte, head+1)
		if n, err := batch.WriteBatch([][]byte{bufs[0], invalid, bufs[1]}, head); n != 1 || !errors.Is(err, unix.EAFNOSUPPORT) {
			t.Fatalf("partial WriteBatch = %d, %v, want 1, EAFNOSUPPORT", n, err)
		}
		readPeer(wire(small, packetIPv4))
		requireEmptyPeer()
	}

	if runtime.GOOS != "linux" {
		return
	}
	over := bytes.Repeat([]byte{0x60}, maxPacket+1)
	if n, err := batch.WriteBatch([][]byte{bufs[0], append(make([]byte, head), over...)}, head); n != 0 || err == nil {
		t.Fatalf("oversized WriteBatch = %d, %v, want preflight error", n, err)
	}
	requireEmptyPeer()
	writePeer(wire(over, packetIPv6))
	writePeer(wire(small, packetIPv4))
	if n, err := batch.ReadBatch(dst, sizes, head); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("oversized ReadBatch = %d, %v, want 0, io.ErrShortBuffer", n, err)
	}
	one := dst[0][head : head+len(small)]
	if n, err := batch.Read(one); n != len(small) || err != nil || !bytes.Equal(one, small) {
		t.Fatalf("Read after oversized batch read = %d, %v, want next packet", n, err)
	}
}
