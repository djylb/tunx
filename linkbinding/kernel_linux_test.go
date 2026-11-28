//go:build linux

package linkbinding_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
	"github.com/djylb/tunx/linkbinding"
	"github.com/djylb/tunx/tundrv"
)

// Bind a TUN device in a private network namespace. Check the kernel
// independently of the driver's readback at install, expiry and teardown.
func TestKernelBindingInNetns(t *testing.T) {
	testkit.InNetns(t, func() error { return kernelBinding(t.Context()) })
}

func kernelBinding(ctx context.Context) (err error) {
	dev, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{Name: "binding%d", MTU: 1500})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dev.Close()) }()
	iface, err := net.InterfaceByIndex(dev.(tunx.RouteOwner).Index())
	if err != nil {
		return err
	}
	v4 := netip.MustParsePrefix("192.0.2.7/32")
	v6 := netip.MustParsePrefix("fd12::7/128")
	check := func(stage string, want4, want6 bool) error {
		addrs, e := iface.Addrs()
		if e != nil {
			return e
		}
		var got4, got6 bool
		for _, a := range addrs {
			got4 = got4 || a.String() == v4.String()
			got6 = got6 || a.String() == v6.String()
		}
		if got4 != want4 || got6 != want6 {
			return fmt.Errorf("%s: kernel addresses %v; want IPv4 %v, IPv6 %v", stage, addrs, want4, want6)
		}
		return nil
	}
	clock := timeshim.NewFake(time.Unix(100, 0))
	var forward, back linkbinding.Message
	p, err := (linkbinding.Provider{Clock: clock}).Serve(ctx, func(_ context.Context, m linkbinding.Message) error { forward = m; return nil }, func(context.Context) (linkbinding.Snapshot, error) {
		return linkbinding.Snapshot{Addresses: []netip.Prefix{v4, v6}, Preferred6: time.Unix(102, 0), Valid6: time.Unix(104, 0)}, nil
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	c, err := (linkbinding.Client{Clock: clock}).Attach(ctx, func(_ context.Context, m linkbinding.Message) error { back = m; return nil }, linkbinding.IPDevice(dev.(tunx.Configurable)))
	if err != nil {
		return err
	}
	if _, err = c.Receive(forward); err != nil {
		return errors.Join(err, c.Close())
	}
	if err = check("install", true, true); err != nil {
		return errors.Join(err, c.Close())
	}
	if c.Path(linkbinding.IPv4).Address.IsValid() {
		return errors.Join(errors.New("admitted before echo"), c.Close())
	}
	if _, err = p.Receive(back); err != nil {
		return errors.Join(err, c.Close())
	}
	if ok, e := c.Receive(forward); !ok || e != nil {
		return errors.Join(fmt.Errorf("echo not confirmed: %v %w", ok, e), c.Close())
	}
	clock.Advance(4 * time.Second)
	if err = check("IPv6 expiry", true, false); err != nil {
		return errors.Join(err, c.Close())
	}
	if err = c.Close(); err != nil {
		return err
	}
	return check("close", false, false)
}
