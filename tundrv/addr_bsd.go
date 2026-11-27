//go:build darwin || openbsd

package tundrv

import "golang.org/x/sys/unix"

type lifetimeSeconds = int64

const siocAIFADDRIn6 = 0x8080691a // _IOW('i', 26, struct in6_aliasreq)

func addIPv4(fd int, req *ifaliasreq) error  { return ioctl(fd, unix.SIOCAIFADDR, req) }
func addIPv6(fd int, req *in6Aliasreq) error { return ioctl(fd, siocAIFADDRIn6, req) }
