package tundrv

import (
	"errors"
	"io"
	"testing"

	"github.com/djylb/tunx"
)

func TestNumbered(t *testing.T) {
	taken := map[string]bool{"tun-a0": true, "tun-a1": true}
	if got := numbered("tun-a%d", func(n string) bool { return taken[n] }); got != "tun-a2" {
		t.Fatalf("numbered = %q", got)
	}
	if got := numbered("utun", func(string) bool { return true }); got != "utun" {
		t.Fatalf("no pattern: %q", got)
	}
}

func TestStableGUID(t *testing.T) {
	a1, a2, a3, a4 := stableGUID("test", "tun-a0")
	b1, b2, b3, b4 := stableGUID("test", "tun-a0")
	if a1 != b1 || a2 != b2 || a3 != b3 || a4 != b4 {
		t.Fatal("GUID not stable")
	}
	c1, c2, c3, c4 := stableGUID("test", "tun-a1")
	if a1 == c1 && a2 == c2 && a3 == c3 && a4 == c4 {
		t.Fatal("different names share a GUID")
	}
	if a3>>12 != 5 || a4[0]>>6 != 2 {
		t.Fatalf("version/variant bits: %x %x", a3, a4[0])
	}
}

func TestReadShortBufferAndMTULimits(t *testing.T) {
	d := &dev{bufs: [][]byte{make([]byte, offset+10), make([]byte, offset+1)}, sizes: []int{10, 1}, n: 2}
	if n, err := d.Read(make([]byte, 9)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short read %d, %v", n, err)
	}
	if n, err := d.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("next packet %d, %v", n, err)
	}
	for _, mtu := range []int{-1, 0, 575, 65536} {
		if _, err := new(Driver).OpenTUN(tunx.TunConfig{MTU: mtu}); err == nil {
			t.Fatalf("opened MTU %d", mtu)
		}
		if err := d.SetMTU(mtu); err == nil {
			t.Fatalf("set MTU %d", mtu)
		}
	}
}
