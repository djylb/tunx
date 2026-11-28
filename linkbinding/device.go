package linkbinding

import (
	"net/netip"
	"slices"

	"github.com/djylb/tunx"
)

// Plan is the complete configuration a Device installs. An empty plan
// withdraws everything previously installed.
type Plan struct {
	// Addresses are host prefixes on an IP device and subnet prefixes
	// (retaining host bits) on an Ethernet device.
	Addresses []netip.Prefix
	// Gateways are next hops, at most one per family. IP devices receive none.
	Gateways []netip.Addr
}

// Device installs a whole plan, then checks that both families (including
// deletions) still match the last install. Both callbacks are serialized.
type Device struct {
	// Install replaces the device configuration with the plan.
	Install func(Plan) error
	// Verified repeats the readback of the last installed plan.
	Verified func() bool
	// Layer selects the plan form: tunx.L3 or tunx.L2.
	Layer tunx.Layer
}

// IPDevice adapts an exclusively owned configurable IP interface. Each new
// plan uses a fresh device generation. Verification repeats its readback.
func IPDevice(d tunx.Configurable) Device {
	if d == nil {
		return Device{}
	}
	var version uint64
	var addresses []netip.Prefix
	check := func() bool {
		a, err := d.Configure(version, addresses, nil)
		return err == nil && a.V4 == version && a.V6 == version
	}
	return Device{Layer: tunx.L3, Install: func(p Plan) error {
		if version == 0 || !slices.Equal(addresses, p.Addresses) {
			version++
			addresses = slices.Clone(p.Addresses)
		}
		a, err := d.Configure(version, addresses, nil)
		if err != nil {
			return err
		}
		if a.V4 != version || a.V6 != version {
			return ErrReadback
		}
		return nil
	}, Verified: check}
}
