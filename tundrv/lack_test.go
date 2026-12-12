package tundrv

import (
	"testing"

	"github.com/djylb/tunx"
)

// Every reason the driver gives has its class, and only then.
func TestDetectLackMatchesReasons(t *testing.T) {
	c := new(Driver).Detect()
	if c.TUN != (c.TUNLack == tunx.LackNone) || c.TUN == (len(c.WhyTUN) > 0) {
		t.Fatalf("TUN %v lack %v why %q", c.TUN, c.TUNLack, c.WhyTUN)
	}
	if (c.NoFwd4 == "") != (c.Fwd4Lack == tunx.LackNone) || (c.NoFwd6 == "") != (c.Fwd6Lack == tunx.LackNone) {
		t.Fatalf("forwarding %q/%v %q/%v", c.NoFwd4, c.Fwd4Lack, c.NoFwd6, c.Fwd6Lack)
	}
}
