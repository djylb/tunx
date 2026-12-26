//nolint:wrapcheck,testableexamples // Plain errors keep the example short. Creating a device requires privileges.
package tundrv_test

import (
	"fmt"
	"net/netip"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/tundrv"
)

func open(addr, network netip.Prefix, handle func(packet []byte)) error {
	var driver tundrv.Driver
	dev, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()

	conf, ok := dev.(tunx.Configurable)
	if !ok {
		return tunx.ErrNoDriver
	}
	routes := []tunx.Route{{Dst: network}}
	if _, err = conf.Configure(1, []netip.Prefix{addr}, routes); err != nil {
		return err
	}

	buf := make([]byte, 1500)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			return err
		}
		handle(buf[:n])
	}
}

// The host sends everything for 198.51.100.0/24 to this program. Creating a
// native TUN needs device access and network administration privileges.
func ExampleDriver_OpenTUN() {
	err := open(netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("198.51.100.0/24"), func(packet []byte) {
		fmt.Println(len(packet))
	})
	fmt.Println(err)
}
