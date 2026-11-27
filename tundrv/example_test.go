package tundrv_test

import (
	"fmt"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/tundrv"
)

// Creating a native TUN needs device access and network administration privileges.
func ExampleDriver_OpenTUN() { //nolint:testableexamples // Native device creation requires privileges.
	var driver tundrv.Driver
	dev, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
	if err != nil {
		panic(err)
	}
	fmt.Println(dev.MTU())
	if err := dev.Close(); err != nil {
		panic(err)
	}
}
