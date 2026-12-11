package ifplan_test

import (
	"fmt"
	"net/netip"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

func ExampleOnLink() {
	addresses := []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24")}
	routes := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for _, prefix := range ifplan.OnLink(addresses, tunx.DirectRoutes(routes)) {
		fmt.Println(prefix.Dst)
	}
	// Output:
	// 198.51.100.0/24
	// 192.0.2.0/24
}
