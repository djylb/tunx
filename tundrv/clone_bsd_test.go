//go:build freebsd || openbsd

package tundrv

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/djylb/tunx"
)

func nativeFile(x *dev) *os.File { return x.file }

func TestBSDRouteConflictRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var d Driver
	open := func() *dev {
		t.Helper()
		pd, err := d.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pd.Close(); err != nil {
				t.Error(err)
			}
		})
		return pd.(*dev)
	}
	owner, other := open(), open()
	r := netip.MustParsePrefix("198.19.78.0/24")
	otherAddr := []netip.Prefix{netip.MustParsePrefix("198.18.79.1/32")}
	ownerAddr := netip.MustParsePrefix("198.18.78.1/32")
	if _, err := owner.Configure(1, []netip.Prefix{ownerAddr}, tunx.DirectRoutes([]netip.Prefix{r})); err != nil {
		t.Fatal(err)
	}
	// The local host route and the explicit static route can have different priorities.
	got, err := other.Configure(1, otherAddr, tunx.DirectRoutes([]netip.Prefix{r, ownerAddr}))
	if err == nil || got != (tunx.Applied{V6: 1}) {
		t.Fatalf("conflicting route: %+v, %v", got, err)
	}
	if _, owned := other.OwnedRoutes(); len(owned) != 0 {
		t.Fatalf("claimed foreign route: %v", owned)
	}
	if _, err = other.Configure(2, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !routedVia(t, r, owner.Index()) {
		t.Fatal("foreign route removed")
	}
	if _, err = d.OpenTUN(tunx.TunConfig{Name: owner.Name(), MTU: 1400}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("opening occupied name: %v", err)
	}
	if err = other.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := d.OpenTUN(tunx.TunConfig{Name: other.Name(), MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := replacement.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err = other.SetMTU(1280); !errors.Is(err, net.ErrClosed) || replacement.MTU() != 1400 {
		t.Fatalf("closed device updated a reused unit: %v", err)
	}
	if _, err = other.Configure(3, otherAddr, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("configured closed device: %v", err)
	}
}
