package tundrv_test

import (
	"fmt"
	"net/netip"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/tundrv"
)

// The host sends everything for 198.51.100.0/24 to this program. Creating a
// native TUN needs device access and network administration privileges.
func ExampleDriver_OpenTUN() { //nolint:testableexamples // Native device creation requires privileges.
	network := netip.MustParsePrefix("198.51.100.0/24")
	var driver tundrv.Driver
	dev, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
	if err != nil {
		panic(err)
	}
	defer func() { _ = dev.Close() }()

	conf, ok := dev.(tunx.Configurable)
	if !ok {
		panic(tunx.ErrNoDriver)
	}
	addrs := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	if _, err = conf.Configure(1, addrs, []tunx.Route{{Dst: network}}); err != nil {
		panic(err)
	}

	buf := make([]byte, 1500)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			panic(err)
		}
		fmt.Printf("IPv%d packet, %d bytes\n", buf[0]>>4, n)
	}
}
