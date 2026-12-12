//go:build darwin

package routedrv

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/djylb/lifecycle/rt"
	"github.com/djylb/tunx"
)

func interfaceID(name string) (uint64, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return uint64(i.Index), nil
}

func bindSocket(_ tunx.RouteConfig, network string, index int, conn syscall.RawConn) error {
	if index <= 0 || uint64(index) > 0xffffffff {
		return fmt.Errorf("tunx: invalid physical uplink index %d: %w", index, unix.EINVAL)
	}
	v4, err := ipVersion(network)
	if err != nil {
		return err
	}
	level, opt := unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	if v4 {
		level, opt = unix.IPPROTO_IP, unix.IP_BOUND_IF
	}
	err = socketOption(conn, func(fd uintptr) error { return unix.SetsockoptInt(int(fd), level, opt, index) })
	if err != nil {
		return fmt.Errorf("tunx: bind %s socket to uplink index %d: %w", network, index, err)
	}
	return nil
}

type policyStore struct {
	fsys *rt.OSFS
	lock *os.File
	path string
}

func lockPolicy(base uint32) (policyStore, error) {
	// /var/run is root-owned and cleared on boot together with the kernel RIB.
	const dir = "/var/run"
	root, err := os.OpenRoot(dir)
	if err != nil {
		return policyStore{}, err
	}
	defer func() { _ = root.Close() }()
	path := "tunx-route-" + strconv.FormatUint(uint64(base), 10)
	f, err := root.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return policyStore{}, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return policyStore{}, fmt.Errorf("tunx: policy %d is claimed: %w", base, fs.ErrExist)
		}
		return policyStore{}, err
	}
	fsys, err := rt.OpenOSFS(dir)
	if err != nil {
		return policyStore{}, errors.Join(err, f.Close())
	}
	return policyStore{fsys: fsys, lock: f, path: path + ".json"}, nil
}

func (s policyStore) close() error          { return errors.Join(s.lock.Close(), s.fsys.Close()) }
func (s policyStore) read() ([]byte, error) { return s.fsys.ReadFile(s.path) }
func (s policyStore) write(b []byte) error {
	return rt.Publish(s.fsys, s.path, bytes.NewReader(b), 0o600)
}
func (*policy) setMetric(_ uint64, _, _ bool) error { return nil }
func (*policy) restoreMetric(_ metricBackup) error {
	return errors.New("tunx: unexpected Windows metric in Darwin journal")
}

var endian = binary.NativeEndian

func inetAddr(b []byte) netip.Addr {
	if len(b) < 2 {
		return netip.Addr{}
	}
	switch b[1] {
	case unix.AF_INET:
		if len(b) >= 8 {
			return netip.AddrFrom4([4]byte(b[4:8]))
		}
	case unix.AF_INET6:
		if len(b) >= 24 {
			a := [16]byte(b[8:24])
			// The Darwin RIB embeds the link index in link-local addresses.
			if a[0] == 0xfe && a[1]&0xc0 == 0x80 {
				a[2], a[3] = 0, 0
			}
			return netip.AddrFrom16(a)
		}
	}
	return netip.Addr{}
}

func readTable(v4 bool, marker uint32) (routeTable, error) {
	family := unix.AF_INET6
	if v4 {
		family = unix.AF_INET
	}
	// FetchRIB probes the size again when the table grew before the copy (ENOMEM).
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	table := make(routeTable)
	for len(rib) > 0 {
		if len(rib) < unix.SizeofRtMsghdr {
			return nil, io.ErrUnexpectedEOF
		}
		size := int(endian.Uint16(rib))
		if size < unix.SizeofRtMsghdr || size > len(rib) {
			return nil, io.ErrUnexpectedEOF
		}
		m := rib[:size]
		rib = rib[size:]
		flags := endian.Uint32(m[8:])
		// Skip neighbour cache entries. The kernel also sets RTF_LLINFO on
		// static IPv6 host routes to an on-link interface such as lo0.
		owned := flags&(unix.RTF_STATIC|unix.RTF_PROTO1) == unix.RTF_STATIC|unix.RTF_PROTO1
		if flags&unix.RTF_UP == 0 || flags&unix.RTF_WASCLONED != 0 || flags&unix.RTF_LLINFO != 0 && !owned {
			continue
		}
		var a [unix.RTAX_MAX][]byte
		data := m[unix.SizeofRtMsghdr:]
		fields := endian.Uint32(m[12:])
		for i := range a {
			if fields&(1<<i) == 0 {
				continue
			}
			if len(data) == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			n := int(data[0])
			aligned := max(4, (n+3)&^3)
			if aligned > len(data) {
				return nil, io.ErrUnexpectedEOF
			}
			a[i] = data[:n]
			data = data[aligned:]
		}
		dst := inetAddr(a[unix.RTAX_DST])
		if !dst.IsValid() || dst.Is4() != v4 {
			continue
		}
		var bits int
		if flags&unix.RTF_HOST != 0 {
			bits = dst.BitLen()
		} else {
			// A mask has a variable length and can have AF_UNSPEC. Its
			// address starts at the offset for the destination family.
			mask := make(net.IPMask, dst.BitLen()/8)
			offset := 8
			if v4 {
				offset = 4
			}
			if raw := a[unix.RTAX_NETMASK]; len(raw) > offset {
				copy(mask, raw[offset:])
			}
			var total int
			bits, total = mask.Size()
			if total != dst.BitLen() {
				continue
			}
		}
		row := nativeRoute{Link: uint64(endian.Uint16(m[4:])), Dst: netip.PrefixFrom(dst, bits).Masked(), Scoped: flags&unix.RTF_IFSCOPE != 0}
		gw := a[unix.RTAX_GATEWAY]
		if flags&unix.RTF_GATEWAY != 0 {
			row.Gateway = inetAddr(gw)
		}
		direct := len(gw) >= 4 && gw[1] == unix.AF_LINK && uint64(endian.Uint16(gw[2:])) == row.Link
		marked := flags&(unix.RTF_STATIC|unix.RTF_PROTO1) == unix.RTF_STATIC|unix.RTF_PROTO1 && endian.Uint32(m[44:]) == marker && (direct || row.Gateway.IsValid()) && flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) == 0
		table[row] = observedRoute{marked: marked, unreachable: flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0, localDelivery: dst.IsLoopback() || flags&(unix.RTF_LOCAL|unix.RTF_BROADCAST|unix.RTF_MULTICAST) != 0}
	}
	return table, nil
}

func routeSocket() (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

func sockAddr(a netip.Addr) []byte {
	if a.Is4() {
		b := make([]byte, unix.SizeofSockaddrInet4)
		b[0], b[1] = byte(len(b)), unix.AF_INET
		copy(b[4:], a.AsSlice())
		return b
	}
	b := make([]byte, unix.SizeofSockaddrInet6)
	b[0], b[1] = byte(len(b)), unix.AF_INET6
	copy(b[8:], a.AsSlice())
	return b
}

func changeRoute(row nativeRoute, add bool, marker uint32) error {
	ifi, err := net.InterfaceByIndex(int(row.Link))
	if err != nil {
		return err
	}
	link := make([]byte, unix.SizeofSockaddrDatalink)
	link[0], link[1] = byte(len(link)), unix.AF_LINK
	endian.PutUint16(link[2:], uint16(ifi.Index))
	link[5] = byte(copy(link[8:], ifi.Name))
	gw := link
	flags := uint32(unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO1)
	if row.Scoped {
		flags |= unix.RTF_IFSCOPE
	}
	if row.Gateway.IsValid() {
		flags |= unix.RTF_GATEWAY
		gw = sockAddr(row.Gateway)
		if row.Gateway.Is6() && row.Gateway.IsLinkLocalUnicast() {
			endian.PutUint32(gw[24:], uint32(ifi.Index))
		}
	}
	dst := row.Dst.Addr()
	if dst.BitLen() == row.Dst.Bits() {
		flags |= unix.RTF_HOST
	}
	mask, _ := netip.AddrFromSlice(net.CIDRMask(row.Dst.Bits(), dst.BitLen()))
	var header [unix.SizeofRtMsghdr]byte
	m := header[:]
	m[2], m[3] = unix.RTM_VERSION, unix.RTM_DELETE
	if add {
		m[3] = unix.RTM_ADD
	}
	endian.PutUint16(m[4:], uint16(row.Link))
	endian.PutUint32(m[8:], flags)
	endian.PutUint32(m[12:], unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK|unix.RTA_IFP)
	endian.PutUint32(m[32:], unix.RTV_HOPCOUNT)
	endian.PutUint32(m[44:], marker)
	for _, a := range [][]byte{sockAddr(dst), gw, sockAddr(mask), link} {
		m = append(m, a...)
		for len(m)%4 != 0 {
			m = append(m, 0)
		}
	}
	endian.PutUint16(m, uint16(len(m)))
	fd, err := routeSocket()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	_, err = unix.Write(fd, m)
	if errors.Is(err, unix.EEXIST) {
		return fs.ErrExist
	}
	if err != nil {
		return fmt.Errorf("tunx: route %s: %w", row.Dst, err)
	}
	return nil
}

func watchRoutes(ctx context.Context, r *nativeRouter, report func(tunx.RouteCheck, error)) {
	fd, err := routeSocket()
	if err != nil {
		report(tunx.RouteCheck{}, err)
		return
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		report(tunx.RouteCheck{}, err)
		return
	}
	f := os.NewFile(uintptr(fd), "route events")
	stop := make(chan struct{})
	defer close(stop)
	defer func() { _ = f.Close() }()
	go func() {
		select {
		case <-ctx.Done():
		case <-r.done:
		case <-stop:
			return
		}
		_ = f.Close()
	}()
	buf := make([]byte, 65536)
	for {
		n, e := f.Read(buf)
		if e != nil {
			if !errors.Is(e, os.ErrClosed) {
				report(tunx.RouteCheck{}, e)
			}
			return
		}
		if n < 4 {
			continue
		}
		switch buf[3] {
		case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
			check, e := r.Routes()
			if errors.Is(e, net.ErrClosed) {
				return
			}
			report(check, e)
		}
	}
}

// Give sockets bound to the original uplink an explicit scoped default while
// any router captures that family. A scoped default supplied by the host
// takes precedence and remains outside our ownership.
func scopeDefaults(p *policy, v4 bool, before routeTable, want map[nativeRoute]bool) {
	used := false
	for _, r := range p.links {
		for _, prefix := range r.plan.via {
			if prefix.Addr().Is4() == v4 {
				used = true
				break
			}
		}
	}
	if !used {
		return
	}
	for row := range before {
		if row.Scoped || row.Dst.Bits() != 0 || p.links[row.Link] != nil {
			continue
		}
		row.Scoped = true
		foreign := false
		for scoped, observed := range before {
			if scoped.Scoped && scoped.Link == row.Link && scoped.Dst == row.Dst && (!observed.marked || !slices.Contains(p.log.Routes, scoped)) {
				foreign = true
				break
			}
		}
		if !foreign {
			want[row] = true
		}
	}
}

func pathMetric(_ nativeRoute, obs observedRoute) (uint64, error) { return uint64(obs.metric), nil }

func transportIndex(link uint64) (int, error) { return int(link), nil }

func privileged() (tunx.Lack, string) {
	if os.Geteuid() != 0 {
		return tunx.LackDenied, "not root: run with root privileges"
	}
	return tunx.LackNone, ""
}
