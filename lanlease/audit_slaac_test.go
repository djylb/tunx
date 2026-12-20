package lanlease

import (
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/tunx/pkt"
)

// Router lifetime and address lifetime are independent. A replacement with
// a usable prefix must be selectable after the old default router expires.
func TestAuditSLAACRouterReplacement(t *testing.T) {
	start := time.Unix(100, 0)
	options := SelectOptions{MAC: pkt.MAC{2, 0, 0, 0, 0, 1}}
	first := pkt.RouterAdvertisement{
		Router: netip.MustParseAddr("fe80::1"), Lifetime: time.Second,
		Prefixes: []pkt.PrefixInformation{{
			Prefix: netip.MustParsePrefix("2001:db8:1::/64"),
			OnLink: true, Autonomous: true,
			Preferred: time.Hour, Valid: 2 * time.Hour,
		}},
	}
	old := (SLAAC{}).Update(first, start, options)
	for _, prefix := range []string{"2001:db8:1::/64", "2001:db8:2::/64"} {
		t.Run(prefix, func(t *testing.T) {
			next := first
			next.Router = netip.MustParseAddr("fe80::2")
			next.Prefixes = []pkt.PrefixInformation{first.Prefixes[0]}
			next.Prefixes[0].Prefix = netip.MustParsePrefix(prefix)
			if got := old.Update(next, start, options); got != old {
				t.Fatal("replaced a default router whose lifetime is still live")
			}
			now := start.Add(2 * time.Second)
			for _, previous := range []SLAAC{old, old.At(now)} {
				got := previous.Update(next, now, options)
				if got.Gateway(now) != next.Router || !next.Prefixes[0].Prefix.Contains(got.Address.Addr()) {
					t.Fatalf("expired router prevented replacement: address=%s gateway=%s", got.Address, got.Gateway(now))
				}
			}
		})
	}
	withoutPrefix := pkt.RouterAdvertisement{Router: netip.MustParseAddr("fe80::2"), Lifetime: time.Minute}
	if got := old.Update(withoutPrefix, start.Add(2*time.Second), options); got != old {
		t.Fatal("a replacement without an eligible prefix discarded a valid address")
	}
}
