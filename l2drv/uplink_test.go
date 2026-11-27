package l2drv

import (
	"net"
	"testing"

	"github.com/djylb/tunx"
)

func TestProxyLANIdentity(t *testing.T) {
	for _, tc := range []struct {
		c    Config
		name string
	}{
		{Config{}, ""},
		{Config{Parent: "parent"}, "parent"},
		{Config{Bridge: "bridge", Parent: "parent"}, ""},
		{Config{Kind: tunx.AttachMACVLAN, Bridge: "bridge", Parent: "parent"}, "parent"},
		{Config{Kind: tunx.AttachBridge, Bridge: "bridge", Parent: "parent"}, "bridge"},
	} {
		if got := tc.c.proxyLAN(); got != tc.name {
			t.Fatalf("%+v: got %q, want %q", tc.c, got, tc.name)
		}
	}
	lan := net.Interface{Name: "lan", Index: 7, Flags: net.FlagUp | net.FlagBroadcast, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	newLAN := lan
	newLAN.Index++
	if !ethernetLAN(&lan) || sameLAN(&lan, &newLAN) {
		t.Fatal("same-name replacement accepted")
	}
	newLAN.Flags |= net.FlagPointToPoint
	if ethernetLAN(&newLAN) {
		t.Fatal("point-to-point link accepted as a proxy LAN")
	}
}
