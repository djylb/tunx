package l2drv

import (
	"testing"

	"github.com/djylb/tunx"
)

func TestNamedInterfaceAttachment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		c     Config
		iface string
		want  tunx.Attach
	}{
		{"automatic", Config{Prefix: "t-"}, "lan0", tunx.AttachMACVLAN},
		{"configured bridge", Config{Prefix: "t-", Kind: tunx.AttachBridge, Bridge: "lan0"}, "lan0", tunx.AttachBridge},
		{"another interface", Config{Prefix: "t-", Kind: tunx.AttachBridge, Bridge: "lan0"}, "lan1", tunx.AttachMACVLAN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Driver{c: tc.c}
			got := d.Attachers(tc.iface)
			if len(got) != 1 || got[0].Kind() != tc.want {
				t.Fatalf("attachers %v, want one %s", got, tc.want)
			}
		})
	}
}
