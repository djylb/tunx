//go:build !freebsd && !openbsd

package tundrv

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

const offset = tunx.Headroom

func (dr *Driver) open(c tunx.TunConfig) (tunx.Device, error) {
	d, err := dr.create(c)
	if err != nil {
		return nil, err
	}
	name, err := d.Name()
	if err != nil {
		_ = closeTUN(d)
		return nil, err
	}
	dev, err := newDev(d, name, c)
	if err != nil {
		return nil, err
	}
	return dev, nil
}

// dev exposes the native batch path and stages excess packets when a
// caller supplies fewer buffers than a single native read can fill.
type dev struct {
	d        tun.Device
	name     string
	bufs     [][]byte
	sizes    []int
	wbuf     []byte
	readErr  error
	plat     platform
	n, i     int
	rmu, wmu sync.Mutex
	offload  tunx.Offload
}

var _ tunx.BatchDevice = (*dev)(nil)

func newDev(d tun.Device, name string, c tunx.TunConfig) (*dev, error) {
	x := &dev{d: d, name: name, offload: nativeOffload(d)}
	bs := max(d.BatchSize(), 1)
	x.bufs, x.sizes = make([][]byte, bs), make([]int, bs)
	for i := range x.bufs {
		x.bufs[i] = make([]byte, offset+max(c.MTU, 1500)+64)
	}
	x.wbuf = make([]byte, offset+maxPacket)
	if err := x.plat.init(x, c); err != nil {
		return nil, errors.Join(err, x.plat.close(), closeTUN(d))
	}
	return x, nil
}

func (x *dev) BatchSize() int        { return len(x.bufs) }
func (x *dev) Offload() tunx.Offload { return x.offload }

func (x *dev) Read(b []byte) (int, error) {
	var sizes [1]int
	_, err := x.ReadBatch([][]byte{b}, sizes[:], 0)
	return sizes[0], err
}

func (x *dev) ReadBatch(bufs [][]byte, sizes []int, head int) (int, error) {
	if err := packetReadArgs(bufs, sizes, head); err != nil || len(bufs) == 0 {
		return 0, err
	}
	x.rmu.Lock()
	defer x.rmu.Unlock()

	if x.i == x.n {
		if head >= offset && len(bufs) >= x.BatchSize() && x.directRead(bufs[:x.BatchSize()], head) {
			return x.readNative(bufs[:x.BatchSize()], sizes[:x.BatchSize()], head)
		}
		n, err := x.readNative(x.bufs, x.sizes, offset)
		if n == 0 {
			return 0, err
		}
		x.n, x.i, x.readErr = n, 0, err
	}

	count := min(len(bufs), x.n-x.i)
	for i, b := range bufs[:count] {
		p := x.bufs[x.i][offset : offset+x.sizes[x.i]]
		x.i++
		if len(b)-head < len(p) {
			return i, io.ErrShortBuffer
		}
		sizes[i] = copy(b[head:], p)
	}
	if x.i == x.n {
		return count, x.readErr
	}
	return count, nil
}

func (x *dev) directRead(bufs [][]byte, head int) bool {
	for _, b := range bufs {
		if len(b)-head < len(x.bufs[0])-offset {
			return false
		}
	}
	return true
}

func (x *dev) readNative(bufs [][]byte, sizes []int, head int) (int, error) {
	for {
		n, err := x.d.Read(bufs, sizes, head)
		if n > 0 || (err != nil && !errors.Is(err, tun.ErrTooManySegments)) {
			return n, err
		}
	}
}

func (x *dev) Write(b []byte) (int, error) {
	if err := packetWriteArgs([][]byte{b}, 0); err != nil {
		return 0, err
	}
	x.wmu.Lock()
	defer x.wmu.Unlock()
	copy(x.wbuf[offset:], b)
	if _, err := x.WriteBatch([][]byte{x.wbuf[: offset+len(b) : offset+len(b)]}, offset); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (x *dev) WriteBatch(bufs [][]byte, head int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	if head < offset {
		return 0, io.ErrShortBuffer
	}
	if err := packetWriteArgs(bufs, head); err != nil {
		return 0, err
	}
	n, err := x.d.Write(bufs, head)
	if runtime.GOOS == "linux" {
		// The native Linux adapter returns bytes after coalescing.
		if err != nil {
			return 0, err
		}
		return len(bufs), nil
	}
	return n, err
}

// SetMTU resizes this device in place when its reader can still hold a
// complete packet. A larger batch needs a newly opened device: Read may
// already be blocked in the kernel with its old buffers.
func (x *dev) SetMTU(mtu int) error {
	if err := validateMTU(mtu); err != nil {
		return err
	}
	if mtu > len(x.bufs[0])-offset {
		return errors.ErrUnsupported
	}
	return x.plat.setMTU(mtu)
}
func (x *dev) Layer() tunx.Layer     { return tunx.L3 }
func (x *dev) MAC() net.HardwareAddr { return nil }
func (x *dev) Name() string          { return x.name }
func (x *dev) Close() error          { return errors.Join(x.plat.close(), closeTUN(x.d)) }

// Interface changes, including repeated MTU changes, can fill the
// device notification queue even when the packet reader is idle.
// After Close signals the OS listeners, drain through their shutdown
// notification so none remains blocked trying to enqueue an event.
func closeTUN(d tun.Device) error {
	err := d.Close()
	for range d.Events() {
	}
	// On Linux the event listener can exit after the shutdown signal and
	// close its cancellation pipe before Close writes the wakeup byte.
	// The backend has already closed the device in this case.
	if pipeErr, ok := errors.AsType[*os.PathError](err); ok && pipeErr.Op == "write" && errors.Is(pipeErr.Err, os.ErrClosed) {
		return nil
	}
	return err
}
