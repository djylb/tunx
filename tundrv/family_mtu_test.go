package tundrv

import (
	"errors"
	"testing"
)

func TestFamilyMTUPartialWrite(t *testing.T) {
	rows := [2]uint32{1500, 1500}
	each := func(visit func(*uint32) error) error {
		for i := range rows {
			if err := visit(&rows[i]); err != nil {
				return err
			}
		}
		return nil
	}
	read := func(row *uint32) uint32 { return *row }
	fault := errors.New("second family write failed")
	fail := true
	write := func(row *uint32, mtu int) error {
		if fail && row == &rows[1] {
			return fault
		}
		*row = uint32(mtu)
		return nil
	}
	if err := setFamilyMTU(each, write, 1280); !errors.Is(err, fault) || rows != [2]uint32{1280, 1500} {
		t.Fatal(rows, err)
	}
	if got := familyMTU(each, read); got != 0 {
		t.Fatalf("partial write reported MTU %d", got)
	}
	fail = false
	if err := setFamilyMTU(each, write, 1280); err != nil || rows != [2]uint32{1280, 1280} || familyMTU(each, read) != 1280 {
		t.Fatal(rows, err)
	}
}
