//go:build freebsd

package tundrv

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

type lifetimeSeconds = unix.Time_t

// scopedRoute is zero: routes are not bound to an interface here.
const scopedRoute = 0

func initPacketHeader(fd int) error {
	const tunSIFHEAD = 0x80047460 // _IOW('t', 96, int)
	return unix.IoctlSetPointerInt(fd, tunSIFHEAD, 1)
}

// FreeBSD appends the virtual host ID to both address requests.
func addIPv4(fd int, addr *ifaliasreq) error {
	req := struct {
		ifaliasreq
		vhid int32
	}{ifaliasreq: *addr}
	const siocAIFADDR = 0x8000692b | uint(unsafe.Sizeof(req))<<16
	return ioctl(fd, siocAIFADDR, &req)
}
func addIPv6(fd int, addr *in6Aliasreq) error {
	req := struct {
		in6Aliasreq
		vhid int32
	}{in6Aliasreq: *addr}
	const siocAIFADDRIn6 = 0x8000691b | uint(unsafe.Sizeof(req))<<16
	return ioctl(fd, siocAIFADDRIn6, &req)
}
