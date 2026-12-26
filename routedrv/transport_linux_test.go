package routedrv

import (
	"net/netip"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/testkit"
)

func TestUpdatePolicyClaimed(t *testing.T) {
	testkit.InNetns(t, func() error {
		cfg := transportConfig()
		release, _, err := Claim(cfg)
		if err != nil {
			return err
		}
		defer release()
		for _, peers := range [][]netip.AddrPort{
			{netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("[2001:db8::9]:443")},
			nil,
		} {
			if err = UpdatePolicy(cfg, tunx.RoutePolicy{TransportPeers: peers}); err != nil {
				return err
			}
		}
		other := cfg
		other.Mark.Value = 0
		other.Mark.Mask = 2
		if UpdatePolicy(other, tunx.RoutePolicy{}) == nil {
			t.Error("peers set through a configuration that differs from the claim")
		}
		return nil
	})
}
