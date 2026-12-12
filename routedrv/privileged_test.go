package routedrv

import (
	"testing"

	"github.com/djylb/tunx"
)

func TestPrivilegedAgreesWithSupported(t *testing.T) {
	lack, why := Privileged()
	if ok, _ := Supported(); !ok {
		if lack != tunx.LackUnsupported {
			t.Fatal(lack, why)
		}
		return
	}
	if (lack == tunx.LackNone) != (why == "") || (lack != tunx.LackNone && lack != tunx.LackDenied) {
		t.Fatal(lack, why)
	}
}
