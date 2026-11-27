//go:build !windows && !linux && !freebsd && !openbsd

package tundrv

func (x *dev) MTU() int {
	mtu, err := x.d.MTU()
	if err != nil {
		return 0
	}
	return mtu
}
