//go:build linux

package rtnl

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// dumpHdr is the request body of a dump: struct fib_rule_hdr and struct
// rtmsg are both 12 bytes, the family first.
const dumpHdr = 12

// walkDump reads all messages of type want from a dump of get.
// The message body is borrowed until visit returns.
func walkDump(fd int, get, want uint16, fam uint8, seq uint32, visit func([]byte)) error {
	msg := make([]byte, unix.SizeofNlMsghdr+dumpHdr)
	msg[unix.SizeofNlMsghdr] = fam
	ne.PutUint32(msg[0:4], uint32(len(msg)))
	ne.PutUint16(msg[4:6], get)
	ne.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(msg[8:12], seq)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	var interrupted bool
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, nm := range msgs {
			if nm.Header.Seq != seq {
				continue
			}
			interrupted = interrupted || nm.Header.Flags&unix.NLM_F_DUMP_INTR != 0
			switch nm.Header.Type {
			case unix.NLMSG_DONE:
				if interrupted {
					return unix.EINTR
				}
				if len(nm.Data) >= 4 {
					if code := int32(ne.Uint32(nm.Data)); code != 0 {
						return unix.Errno(-code)
					}
				}
				return nil
			case unix.NLMSG_OVERRUN:
				return unix.ENOBUFS
			case unix.NLMSG_ERROR:
				if len(nm.Data) >= 4 {
					if code := int32(ne.Uint32(nm.Data[0:4])); code != 0 {
						return unix.Errno(-code)
					}
				}
				return nil
			case want:
				if len(nm.Data) >= dumpHdr {
					visit(nm.Data)
				}
			}
		}
	}
}
