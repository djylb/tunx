//go:build darwin || freebsd || linux || openbsd

package tundrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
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
			const head = tunx.Headroom
			buf := make([]byte, head+3)
			copy(buf[head:], []byte{0x45, 1, 2})
			if n, err := batch.WriteBatch([][]byte{buf}, head); err != nil || n != 1 {
				t.Fatalf("WriteBatch = %d, %v", n, err)
			}
			var raw [16]byte
			n, err := unix.Read(fd[1], raw[:])
			if err != nil || !bytes.HasSuffix(raw[:n], buf[head:]) ||
				n != 3 && !tc.info || n != 7 && tc.info {
				t.Fatalf("batch wire = %x, %v", raw[:n], err)
			}
			if _, err := unix.Write(fd[1], raw[:n]); err != nil {
				t.Fatal(err)
			}
			clear(buf)
			var sizes [1]int
			if n, err := batch.ReadBatch([][]byte{buf}, sizes[:], head); err != nil || n != 1 ||
				sizes[0] != 3 || !bytes.Equal(buf[head:], []byte{0x45, 1, 2}) {
				t.Fatalf("ReadBatch = %d, %v, %v, %x", n, err, sizes, buf)
			}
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
