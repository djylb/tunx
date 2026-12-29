//go:build linux

package rtnl

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// dumpBodyLen is the fixed header the kernel parses after nlmsghdr in a
// dump request of type get. Any bytes beyond it are read as attributes, and
// zero padding there makes the kernel log "bytes leftover after parsing
// attributes". RTM_GETLINK takes struct ifinfomsg and RTM_GETADDR struct
// ifaddrmsg; rtmsg, ndmsg and fib_rule_hdr are all 12 bytes.
func dumpBodyLen(get uint16) int {
	switch get {
	case unix.RTM_GETLINK:
		return unix.SizeofIfInfomsg
	case unix.RTM_GETADDR:
		return unix.SizeofIfAddrmsg
	}
	return unix.SizeofRtMsg
}

// dumpRequest builds the dump request of type get for family fam.
func dumpRequest(get uint16, fam uint8, seq uint32) []byte {
	msg := make([]byte, unix.SizeofNlMsghdr+dumpBodyLen(get))
	msg[unix.SizeofNlMsghdr] = fam
	if get == unix.RTM_GETLINK && fam == unix.AF_BRIDGE {
		msg = attrU32(msg, unix.IFLA_EXT_MASK, 2) // RTEXT_FILTER_BRVLAN
	}
	ne.PutUint32(msg[0:4], uint32(len(msg)))
	ne.PutUint16(msg[4:6], get)
	ne.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(msg[8:12], seq)
	return msg
}

// walkDump reads all messages of type want from a dump of get.
// The message body is borrowed until visit returns.
func walkDump(fd int, get, want uint16, fam uint8, seq uint32, visit func([]byte)) error {
	msg := dumpRequest(get, fam, seq)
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
				if len(nm.Data) > 0 && len(nm.Data) < 4 {
					return unix.EBADMSG
				}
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
				if len(nm.Data) < 4 {
					return unix.EBADMSG
				}
				if code := int32(ne.Uint32(nm.Data)); code != 0 {
					return unix.Errno(-code)
				}
				// A successful ACK does not complete a multipart dump.
			case want:
				if len(nm.Data) < dumpBodyLen(get) {
					return unix.EBADMSG
				}
				visit(nm.Data)
			}
		}
	}
}
