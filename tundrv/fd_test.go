//go:build darwin || freebsd || linux || openbsd

package tundrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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
			if _, err = op.OpenTUNFD(fd[0], tunx.TunConfig{}, tc.info); err == nil {
				t.Fatal("accepted invalid MTU")
			}
			d, err := op.OpenTUNFD(fd[0], tunx.TunConfig{Name: "supplied", MTU: 1300}, tc.info)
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

func echoIPv4(d tunx.Device, peer netip.AddrPort) error {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	payload := []byte("packet from the private namespace")
	if _, err = conn.Write(payload); err != nil {
		return err
	}
	var buf [1500]byte
	var n int
	for {
		n, err = d.Read(buf[:])
		if err != nil {
			return err
		}
		// A newly configured interface can emit IPv6 discovery packets.
		if n == 0 || buf[0]>>4 != 6 {
			break
		}
	}
	const headerLen = 28 // IPv4 and UDP
	if n != headerLen+len(payload) || buf[0] != 0x45 || buf[9] != unix.IPPROTO_UDP || !bytes.Equal(buf[headerLen:n], payload) {
		return fmt.Errorf("unexpected IPv4 packet %x", buf[:n])
	}
	// Reflect the datagram. Swapping addresses preserves the IPv4 checksum.
	src, dst := [4]byte(buf[12:16]), [4]byte(buf[16:20])
	copy(buf[12:16], dst[:])
	copy(buf[16:20], src[:])
	buf[20], buf[21], buf[22], buf[23] = buf[22], buf[23], buf[20], buf[21]
	buf[26], buf[27] = 0, 0
	if _, err = d.Write(buf[:n]); err != nil {
		return err
	}
	n, err = conn.Read(buf[:])
	if err != nil {
		return err
	}
	if !bytes.Equal(buf[:n], payload) {
		return fmt.Errorf("reflected payload %x", buf[:n])
	}
	return nil
}
