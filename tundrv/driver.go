// Package tundrv opens layer 3 packet devices and configures addresses,
// routes and MTUs on Linux, macOS and Windows.
package tundrv

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
)

// offset is the headroom the native devices write their own headers
// into (the Linux virtio header).
const offset = 16

// Driver is the TUN driver. The zero value is ready.
type Driver struct {
	// GUIDNamespace scopes Windows adapter identities. Set it before the first open.
	GUIDNamespace string
	// mu serialises creating interfaces: where the driver numbers names
	// itself (Windows), two opens must not pick the same one.
	mu sync.Mutex
}

var _ tunx.Driver = (*Driver)(nil)

// Name is "tun".
func (*Driver) Name() string { return "tun" }

// Detect reports what this host allows (platform file): TUN devices, and
// per address family whether the host forwards.
func (*Driver) Detect() tunx.Caps { return detect() }

// OpenTUN creates the interface c.Name (a %d in it is numbered; darwin
// names every utun itself) with MTU c.MTU.
func (dr *Driver) OpenTUN(c tunx.TunConfig) (tunx.Device, error) {
	if err := validateMTU(c.MTU); err != nil {
		return nil, err
	}
	dr.mu.Lock()
	d, err := dr.create(c)
	dr.mu.Unlock()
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

// dev adapts a native tun.Device (batched) to one packet per call.
type dev struct {
	d    tun.Device
	name string

	plat platform

	rmu   sync.Mutex
	bufs  [][]byte
	sizes []int
	n, i  int

	wmu  sync.Mutex
	wbuf []byte
}

func newDev(d tun.Device, name string, c tunx.TunConfig) (*dev, error) {
	mtu := c.MTU
	x := &dev{d: d, name: name}
	bs := max(d.BatchSize(), 1)
	x.bufs, x.sizes = make([][]byte, bs), make([]int, bs)
	for i := range x.bufs {
		x.bufs[i] = make([]byte, offset+max(mtu, 1500)+64)
	}
	x.wbuf = make([]byte, offset+65535)
	if err := x.plat.init(x, c); err != nil {
		_ = closeTUN(d)
		return nil, err
	}
	return x, nil
}

func (x *dev) Read(b []byte) (int, error) {
	x.rmu.Lock()
	defer x.rmu.Unlock()
	for x.i >= x.n {
		n, err := x.d.Read(x.bufs, x.sizes, offset)
		if err != nil && n == 0 {
			if errors.Is(err, tun.ErrTooManySegments) {
				continue
			}
			return 0, err
		}
		x.n, x.i = n, 0
	}
	p := x.bufs[x.i][offset : offset+x.sizes[x.i]]
	x.i++
	if len(b) < len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, p), nil
}

func (x *dev) Write(b []byte) (int, error) {
	if len(b) > len(x.wbuf)-offset {
		return 0, errors.New("tunx: packet too large")
	}
	x.wmu.Lock()
	defer x.wmu.Unlock()
	copy(x.wbuf[offset:], b)
	if _, err := x.d.Write([][]byte{x.wbuf[:offset+len(b)]}, offset); err != nil {
		return 0, err
	}
	return len(b), nil
}

func validateMTU(mtu int) error {
	if mtu < 576 || mtu > 65535 {
		return errors.New("tunx: TUN MTU must be in [576, 65535]")
	}
	return nil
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
func (x *dev) Close() error          { x.plat.close(); return closeTUN(x.d) }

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
