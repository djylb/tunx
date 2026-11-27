//go:build darwin

package tundrv

import (
	"net/netip"
	"os"
	"testing"
	"unsafe"
)

// The ioctl structures must match <net/if.h> and <netinet6/in6_var.h>
// (the request numbers encode their sizes).
func TestDarwinIoctlSizes(t *testing.T) {
	for name, got := range map[string]uintptr{
		"ifreq": unsafe.Sizeof(ifreqFlags{}), "ifaliasreq": unsafe.Sizeof(ifaliasreq{}),
		"in6_aliasreq": unsafe.Sizeof(in6Aliasreq{}), "in6_ifreq": unsafe.Sizeof(in6Ifreq{}),
	} {
		want := map[string]uintptr{"ifreq": 32, "ifaliasreq": 64, "in6_aliasreq": 128, "in6_ifreq": 288}[name]
		if got != want {
			t.Errorf("%s: %d bytes, want %d", name, got, want)
		}
	}
	for req, size := range map[uintptr]uintptr{siocAIFADDRIn6: unsafe.Sizeof(in6Aliasreq{}), siocDIFADDRIn6: unsafe.Sizeof(in6Ifreq{})} {
		if got := req >> 16 & 0x1fff; got != size {
			t.Errorf("request %#x encodes %d bytes, want %d", req, got, size)
		}
	}
}

func TestDarwinMask(t *testing.T) {
	if m := mask(netip.MustParsePrefix("10.0.0.0/20")); m != netip.MustParseAddr("255.255.240.0") {
		t.Fatal(m)
	}
	if m := mask(netip.MustParsePrefix("fd00::/65")); m != netip.MustParseAddr("ffff:ffff:ffff:ffff:8000::") {
		t.Fatal(m)
	}
}

func nativeFile(x *dev) *os.File { return x.d.File() }
