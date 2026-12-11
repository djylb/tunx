package routedrv

import (
	"errors"
	"math"
	"net/netip"
	"slices"
	"testing"

	"github.com/djylb/tunx"
)

func TestRouteConfig(t *testing.T) {
	good := tunx.RouteConfig{Table: 100, BlockTable: 101, PriorityBase: 1000, Mark: tunx.Mark{Value: 0x10, Mask: 0xf0}}
	for _, m := range []tunx.Mark{good.Mark, {Value: 0, Mask: 1}} {
		c := good
		c.Mark = m
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	var invalid []tunx.RouteConfig
	for _, table := range []uint32{0, 253, 254, 255} {
		c := good
		c.Table = table
		invalid = append(invalid, c)
		c = good
		c.BlockTable = table
		invalid = append(invalid, c)
	}
	for _, base := range []uint32{0, math.MaxUint32 - tunx.RoutePriorityCount + 2} {
		c := good
		c.PriorityBase = base
		invalid = append(invalid, c)
	}
	for _, mark := range []tunx.Mark{{}, {Value: 3, Mask: 1}} {
		c := good
		c.Mark = mark
		invalid = append(invalid, c)
	}
	same := good
	same.BlockTable = same.Table
	invalid = append(invalid, same)
	for _, r := range []tunx.TableRange{{First: 0, Count: 2}, {First: 99, Count: 2}, {First: 101, Count: 1}, {First: 250, Count: 10}, {First: math.MaxUint32, Count: 2}} {
		c := good
		c.OwnerTables = r
		invalid = append(invalid, c)
	}
	owners := good
	owners.OwnerTables = tunx.TableRange{First: 1000, Count: 64}
	if err := owners.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := TableRouter(good); err == nil {
		t.Fatal("owner router factory without owner tables")
	}
	for _, c := range invalid {
		if c.Validate() == nil {
			t.Fatalf("accepted %+v", c)
		}
		if r, err := Router(c); err == nil || r != nil {
			t.Fatal("invalid router factory")
		}
		if r, err := TableRouter(c); err == nil || r != nil {
			t.Fatal("invalid owner router factory")
		}
		if g, err := Guard(c); err == nil || g != nil {
			t.Fatal("invalid guard factory")
		}
		if release, _, err := Claim(c); err == nil || release != nil {
			t.Fatal("invalid claim")
		}
	}
	if ok, _ := Supported(); !ok {
		if _, err := Router(good); !errors.Is(err, tunx.ErrNoDriver) {
			t.Fatal(err)
		}
		if _, err := Guard(good); !errors.Is(err, tunx.ErrNoDriver) {
			t.Fatal(err)
		}
		if _, _, err := Claim(good); !errors.Is(err, tunx.ErrNoDriver) {
			t.Fatal(err)
		}
	}
}

func TestClaimConfigurationIdentity(t *testing.T) {
	callback := func(n *int) func(int, error) { return func(count int, _ error) { *n += count } }
	cfg := tunx.RouteConfig{Table: 100, BlockTable: 101, PriorityBase: 1000, TunnelLocal: true, Mark: tunx.Mark{Value: 1, Mask: 1}, TransportPeers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, Report: callback(new(int))}
	clone := cfg
	clone.TransportPeers = slices.Clone(cfg.TransportPeers)
	if !sameConfig(cfg, clone) {
		t.Fatal("copied configuration rejected")
	}
	for _, change := range []func(*tunx.RouteConfig){
		func(c *tunx.RouteConfig) { c.Table++ }, func(c *tunx.RouteConfig) { c.BlockTable++ }, func(c *tunx.RouteConfig) { c.PriorityBase++ },
		func(c *tunx.RouteConfig) { c.Mark.Mask++ }, func(c *tunx.RouteConfig) { c.TunnelLocal = false },
		func(c *tunx.RouteConfig) { c.TransportPeers = nil }, func(c *tunx.RouteConfig) { c.Report = callback(new(int)) },
	} {
		other := clone
		change(&other)
		if sameConfig(cfg, other) {
			t.Fatal("accepted differing configuration")
		}
	}
}
