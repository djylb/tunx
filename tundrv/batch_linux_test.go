package tundrv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func openBatchPeer(local, remote netip.Addr, offload bool) (*dev, error) {
	c := tunx.TunConfig{Name: "tun%d", MTU: 1500}
	var d *dev
	if offload {
		device, err := new(Driver).OpenTUN(c)
		if err != nil {
			return nil, err
		}
		d = device.(*dev)
	} else {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		ifr, err := unix.NewIfreq(c.Name)
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		file := os.NewFile(uintptr(fd), "/dev/net/tun")
		native, err := tun.CreateTUNFromFile(file, c.MTU)
		if err != nil {
			_ = file.Close()
			return nil, err
		}
		d, err = newDev(native, ifr.Name(), c)
		if err != nil {
			return nil, err
		}
	}
	if _, err := d.Configure(1, []netip.Prefix{netip.PrefixFrom(local, 32)}, []tunx.Route{{Dst: netip.PrefixFrom(remote, 32)}}); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

type batchObservation struct {
	gso atomic.Bool
	gro atomic.Bool
}

func bridgeTUN(src, dst tunx.BatchDevice, seen *batchObservation) error {
	batch := src.BatchSize()
	bufs := make([][]byte, batch)
	out := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunx.Headroom+1500+64, tunx.Headroom+maxPacket+64)
	}
	for {
		n, err := src.ReadBatch(bufs, sizes, tunx.Headroom)
		if err != nil {
			return err
		}
		if n > 1 {
			seen.gso.Store(true)
		}
		for i, size := range sizes[:n] {
			out[i] = bufs[i][:tunx.Headroom+size]
		}
		if nw, err := dst.WriteBatch(out[:n], tunx.Headroom); err != nil || nw != n {
			return fmt.Errorf("batch write = %d, %w", nw, err)
		}
		for i, b := range out[:n] {
			if len(b)-tunx.Headroom > sizes[i] {
				seen.gro.Store(true)
			}
		}
	}
}

func batchTCP(t testing.TB, offload bool, run func(d *dev, client, server net.Conn) error) batchObservationResult {
	t.Helper()
	local := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("192.0.2.2")
	var serverDev *dev
	var listener *net.TCPListener
	testkit.InNetns(t, func() error {
		var err error
		serverDev, err = openBatchPeer(local, remote, offload)
		if err != nil {
			return err
		}
		listener, err = net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			_ = serverDev.Close()
		}
		return err
	})
	defer func() { _ = serverDev.Close() }()
	defer func() { _ = listener.Close() }()
	seen := new(batchObservation)
	testkit.InNetns(t, func() error {
		clientDev, err := openBatchPeer(remote, local, offload)
		if err != nil {
			return err
		}
		done := make(chan error, 2)
		stopping := make(chan struct{})
		pump := func(src, dst *dev) {
			err := bridgeTUN(src, dst, seen)
			select {
			case <-stopping:
				done <- nil
			default:
				done <- err
			}
		}
		go pump(clientDev, serverDev)
		go pump(serverDev, clientDev)
		defer func() {
			close(stopping)
			_ = clientDev.Close()
			_ = serverDev.Close()
			for range 2 {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		}()
		t.Logf("MTU=%d batch=%d offload=%+v", clientDev.MTU(), clientDev.BatchSize(), clientDev.Offload())
		if (clientDev.Offload().TSO && clientDev.Offload().GRO) != offload {
			return fmt.Errorf("unexpected offloads %+v for mode %t", clientDev.Offload(), offload)
		}
		addr := listener.Addr().String()
		dialer := net.Dialer{Timeout: 5 * time.Second}
		client, err := dialer.DialContext(t.Context(), "tcp4", addr)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		deadline := time.Now().Add(5 * time.Second)
		if err := listener.SetDeadline(deadline); err != nil {
			return err
		}
		server, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		defer func() { _ = server.Close() }()
		return run(clientDev, client, server)
	})
	return batchObservationResult{gso: seen.gso.Load(), gro: seen.gro.Load()}
}

type batchObservationResult struct{ gso, gro bool }

func transferBatchTCP(from, to net.Conn, payload, received []byte) error {
	if _, err := from.Write(payload); err != nil {
		return err
	}
	if _, err := io.ReadFull(to, received); err != nil {
		return err
	}
	if !bytes.Equal(payload, received) {
		return errors.New("TCP payload changed across the batch bridge")
	}
	return nil
}

func TestBatchTCPInNetns(t *testing.T) {
	payload := bytes.Repeat([]byte("TCP over a packet batch\n"), 1024)
	received := make([]byte, len(payload))
	for _, tc := range []struct {
		name    string
		offload bool
	}{{"raw", false}, {"segmentation", true}} {
		t.Run(tc.name, func(t *testing.T) {
			got := batchTCP(t, tc.offload, func(_ *dev, client, server net.Conn) error {
				if err := transferBatchTCP(client, server, payload, received); err != nil {
					return err
				}
				return transferBatchTCP(server, client, payload, received)
			})
			if got.gso != tc.offload || got.gro != tc.offload {
				t.Fatalf("observed GSO=%t GRO=%t", got.gso, got.gro)
			}
		})
	}
}

func BenchmarkBatchTCPInNetns(b *testing.B) {
	for _, tc := range []struct {
		name    string
		offload bool
	}{{"raw", false}, {"segmentation", true}} {
		b.Run(tc.name, func(b *testing.B) {
			payload := bytes.Repeat([]byte("TCP over a packet batch\n"), 1024)
			received := make([]byte, len(payload))
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			batchTCP(b, tc.offload, func(_ *dev, client, server net.Conn) error {
				for b.Loop() {
					if err := transferBatchTCP(client, server, payload, received); err != nil {
						return err
					}
				}
				return nil
			})
		})
	}
}
