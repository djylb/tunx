//go:build linux

package tundrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func TestLinuxTUNInNetns(t *testing.T) {
	testkit.InNetns(t, func() (err error) {
		var driver Driver
		d, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
		if err != nil {
			return err
		}
		dev := d.(*dev)
		defer func() {
			err = errors.Join(err, dev.Close())
			if _, lookupErr := net.InterfaceByName(dev.Name()); lookupErr == nil {
				err = errors.Join(err, errors.New("TUN still exists after close"))
			}
		}()
		if dev.Layer() != tunx.L3 || dev.MTU() != 1400 {
			return fmt.Errorf("opened layer %d with MTU %d", dev.Layer(), dev.MTU())
		}
		addr := netip.MustParsePrefix("192.0.2.1/32")
		route := netip.MustParsePrefix("198.51.100.0/24")
		got, err := dev.Configure(1, []netip.Prefix{addr}, []netip.Prefix{route})
		if err != nil {
			return err
		}
		if got != (tunx.Applied{V4: 1, V6: 1}) {
			return fmt.Errorf("unexpected applied versions %+v", got)
		}
		if err := dev.SetMTU(1280); err != nil {
			return err
		}
		if dev.MTU() != 1280 {
			return fmt.Errorf("updated MTU %d", dev.MTU())
		}
		_, err = dev.Configure(2, nil, nil)
		return err
	})
}
