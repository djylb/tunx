//go:build ignore

package tundrv

// This test substitutes only the OS platform while compiling the production
// constructor unchanged. Run from tundrv with:
// go test -timeout=30s batch.go buffers.go driver.go audit_platform_cleanup_test.go
// It needs no TUN device or network-administration privilege.

import (
	"errors"
	"os"
	"testing"

	"github.com/djylb/tunx"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	auditInitFailure = errors.New("platform initialization failed after opening control descriptor")
	auditControl     *os.File
)

type platform struct{ control *os.File }

func (p *platform) init(*dev, tunx.TunConfig) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	_ = r.Close()
	p.control, auditControl = w, w
	return auditInitFailure
}

func (p *platform) close() error {
	if p.control != nil {
		return p.control.Close()
	}
	return nil
}

func (*platform) setMTU(int) error { return nil }
func (*dev) MTU() int              { return 1500 }
func detect() tunx.Caps            { return tunx.Caps{} }
func nativeOffload(tun.Device) tunx.Offload {
	return tunx.Offload{}
}
func (*Driver) create(tunx.TunConfig) (tun.Device, error) {
	return nil, errors.New("unused in constructor ownership test")
}

type auditNativeDevice struct {
	events chan tun.Event
	closed bool
}

func (*auditNativeDevice) File() *os.File                         { return nil }
func (*auditNativeDevice) Name() (string, error)                  { return "audit", nil }
func (*auditNativeDevice) MTU() (int, error)                      { return 1500, nil }
func (*auditNativeDevice) BatchSize() int                         { return 1 }
func (*auditNativeDevice) Read([][]byte, []int, int) (int, error) { return 0, nil }
func (*auditNativeDevice) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (d *auditNativeDevice) Events() <-chan tun.Event             { return d.events }
func (d *auditNativeDevice) Close() error {
	if !d.closed {
		d.closed = true
		close(d.events)
	}
	return nil
}

func TestAuditPlatformInitFailureClosesControl(t *testing.T) {
	d := &auditNativeDevice{events: make(chan tun.Event)}
	x, err := newDev(d, "audit", tunx.TunConfig{MTU: 1500})
	if auditControl != nil {
		t.Cleanup(func() { _ = auditControl.Close() })
	}
	if x != nil || !errors.Is(err, auditInitFailure) {
		t.Fatalf("newDev returned %v, %v", x, err)
	}
	if !d.closed {
		t.Fatal("native packet device was not closed")
	}
	if _, err := auditControl.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("platform control descriptor survived failed initialization: %v", err)
	}
}
