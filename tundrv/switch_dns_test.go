//go:build integration && (linux || darwin || windows)

package tundrv

import (
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/tunx"
)

func switchTestName(suffix string) string {
	if prefix := os.Getenv("TUNX_SWITCH_TEST_PREFIX"); prefix != "" {
		return prefix + "-" + suffix
	}
	return "tx-" + strings.ToLower(rand.Text()[:12])
}

// TestSwitchDNS changes the DNS servers of a real system. Run it as root
// with TUNX_PRIVILEGED_CI=1 on a disposable one; on Linux it needs
// systemd-resolved.
func TestSwitchDNS(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("needs a disposable host with a per-interface resolver")
	}
	name := switchTestName("dns")
	device, err := new(Driver).OpenTUN(tunx.TunConfig{Name: name, MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
		if _, err := net.InterfaceByName(name); err == nil {
			t.Error("test interface still present")
		}
	}()
	sw := device.(tunx.Switcher)
	d := device.(*dev)
	p := tunx.Plan{Source: "test", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::1/128")}}
	v4, v6 := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")
	for i, servers := range [][]netip.Addr{{v4, v6}, {v6}, nil, {v4}} {
		p.DNS = servers
		if _, err := sw.Switch(uint64(i+1), p); err != nil {
			t.Fatal(err)
		}
		if got, err := d.plat.DNS(); err != nil || !slices.Equal(got, servers) {
			t.Fatalf("DNS %v want %v: %v", got, servers, err)
		}
	}
}
