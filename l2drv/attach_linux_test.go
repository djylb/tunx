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
		want  []tunx.Attach
	}{
		{"automatic", Config{Prefix: "t-"}, "lan0", []tunx.Attach{tunx.AttachBridge, tunx.AttachMACVLAN}},
		{"configured bridge", Config{Prefix: "t-", Kind: tunx.AttachBridge, Bridge: "lan0"}, "lan0", []tunx.Attach{tunx.AttachBridge}},
		{"another interface", Config{Prefix: "t-", Kind: tunx.AttachBridge, Bridge: "lan0"}, "lan1", []tunx.Attach{tunx.AttachBridge}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Driver{c: tc.c}
			got := d.Attachers(tc.iface)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d attachments", len(got))
			}
			for i, a := range got {
				if a.Kind() != tc.want[i] {
					t.Fatalf("attachers %v, want %v", got, tc.want)
				}
			}
		})
	}
}
