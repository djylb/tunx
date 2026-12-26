package tundrv

import "errors"

func setFamilyMTU[T any](each func(func(T) error) error, write func(T, int) error, mtu int) error {
	return each(func(row T) error { return write(row, mtu) })
}

// Report zero until every enabled family agrees.
func familyMTU[T any](each func(func(T) error) error, read func(T) uint32) int {
	var mtu uint32
	found := false
	err := each(func(row T) error {
		value := read(row)
		if found && value != mtu {
			return errors.New("tunx: MTUs of the adapter's address families differ")
		}
		mtu, found = value, true
		return nil
	})
	if err != nil {
		return 0
	}
	return int(mtu)
}
