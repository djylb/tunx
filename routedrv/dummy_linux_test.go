//go:build linux

package routedrv

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/djylb/tunx/internal/testkit"
)

func TestDummyRecoveryInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		const name = "dns-test"
		addr := netip.MustParsePrefix("192.0.2.7/32")
		closeLink, err := OpenDummy(name, addr)
		if err != nil {
			return err
		}
		if err := RemoveDummy(name); err != nil {
			return err
		}
		nextClose, err := OpenDummy(name, addr)
		if err != nil {
			return err
		}
		defer func() { _ = nextClose() }()
		if err := closeLink(); err != nil {
			return err
		}
		if _, err := net.InterfaceByName(name); err != nil {
			return err
		}
		if err := nextClose(); err != nil {
			return err
		}
		if _, err := net.InterfaceByName(name); err == nil {
			return errors.New("dummy still present")
		}
		return nil
	})
}
