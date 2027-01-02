//go:build linux

package rtnl

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

// CapNetAdmin is CAP_NET_ADMIN.
const CapNetAdmin = 12

// ne is netlink's byte order (the host's).
var ne = binary.NativeEndian

// HasCap reports whether capability c is effective in this process.
func HasCap(c uint) bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if c >= 32*uint(len(data)) {
		return false
	}
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false
	}
	return data[c/32].Effective&(1<<(c%32)) != 0
}

// SysctlOn reports a procfs/sysfs flag file reading "1".
func SysctlOn(p string) bool {
	s, err := readValue(p)
	return err == nil && s == "1"
}

// SetIfSysctl writes value to the per-interface sysctl
// /proc/sys/net/<family>/conf/<name>/<key> of one of our own interfaces.
func SetIfSysctl(family, name, key, value string) error {
	if (family != "ipv4" && family != "ipv6") || name == "all" || name == "default" ||
		!sysctlComponent(name) || !sysctlComponent(key) {
		return fs.ErrInvalid
	}
	return os.WriteFile("/proc/sys/net/"+family+"/conf/"+name+"/"+key, []byte(value), 0)
}

func sysctlComponent(s string) bool {
	return s != "." && !strings.ContainsRune(s, 0) && fs.ValidPath(s) && !strings.ContainsRune(s, '/')
}

// ReadInt reads an integer sysfs/procfs file.
func ReadInt(p string) (int, error) {
	s, err := readValue(p)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(s)
}

func readValue(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the supplied path identifies the procfs or sysfs value to read.
	return strings.TrimSpace(string(b)), err
}

// IsBridge reports whether interface name is a Linux bridge.
func IsBridge(name string) (bool, error) {
	if !sysctlComponent(name) {
		return false, fs.ErrInvalid
	}
	_, err := os.Stat("/sys/class/net/" + name + "/bridge")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Master returns the bridge or bond owning name, or "" when none.
func Master(name string) (string, error) {
	if !sysctlComponent(name) {
		return "", fs.ErrInvalid
	}
	p, err := os.Readlink("/sys/class/net/" + name + "/master")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return p[strings.LastIndexByte(p, '/')+1:], nil
}

// Wireless reports a wireless interface.
func Wireless(name string) bool {
	if !sysctlComponent(name) {
		return false
	}
	_, err := os.Stat("/sys/class/net/" + name + "/wireless")
	if err == nil {
		return true
	}
	_, err = os.Stat("/sys/class/net/" + name + "/phy80211")
	return err == nil
}

// DefaultRouteIf is the interface of the IPv4 default route of the main
// table ("" when there is none).
func DefaultRouteIf() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	return defaultRouteIf(f)
}

func defaultRouteIf(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 8 && fields[1] == "00000000" && fields[7] == "00000000" {
			return fields[0], nil
		}
	}
	return "", sc.Err()
}

// LinkUp brings interface index up.
func LinkUp(index int) error { return setLink(0, index, unix.IFF_UP, nil) }

// SetMTU sets the MTU of interface index.
func SetMTU(index, mtu int) error { return setMTU(0, index, mtu) }

func setMTU(fd, index, mtu int) error {
	if mtu < 68 || mtu > 65535 {
		return errors.New("tunx: link MTU must be in [68, 65535]")
	}
	return setLink(fd, index, 0, attrU32(nil, unix.IFLA_MTU, uint32(mtu)))
}

// SetMAC sets the hardware address of interface index.
func SetMAC(index int, mac net.HardwareAddr) error {
	return setLink(0, index, 0, attr(nil, unix.IFLA_ADDRESS, mac))
}

// SetMaster enslaves interface index to bridge master.
func SetMaster(index, master int) error {
	return setLink(0, index, 0, attrU32(nil, unix.IFLA_MASTER, uint32(master)))
}

// msgBytes is the byte view of a fixed-size netlink header struct (the
// wire form of RtMsg, IfInfomsg and IfAddrmsg is their native memory). The
// view aliases m and is only read by the request that sends it.
func msgBytes[T unix.RtMsg | unix.IfInfomsg | unix.IfAddrmsg](m *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(m)), unsafe.Sizeof(*m)) //nolint:gosec // G103: a netlink header struct is plain integers; the length is its own size
}

func setLink(fd, index int, up uint32, attrs []byte) error {
	m := unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: int32(index), Flags: up, Change: up}
	return requestOn(fd, unix.RTM_NEWLINK, unix.NLM_F_ACK, msgBytes(&m), attrs)
}

// macvlanPrivate is MACVLAN_MODE_PRIVATE: sub-interfaces never reach each
// other, not even through a hairpinning switch.
const macvlanPrivate = 1

// AddMacvlan creates the macvlan sub-interface name of parent in private
// mode with hardware address mac and MTU mtu (down).
func AddMacvlan(name, alias string, parent int, mac net.HardwareAddr, mtu int) (*net.Interface, error) {
	attrs := attr(nil, unix.IFLA_IFNAME, append([]byte(name), 0))
	attrs = attrU32(attrs, unix.IFLA_LINK, uint32(parent))
	attrs = attr(attrs, unix.IFLA_ADDRESS, mac)
	attrs = attrU32(attrs, unix.IFLA_MTU, uint32(mtu))
	data := attrU32(nil, unix.IFLA_MACVLAN_MODE, macvlanPrivate)
	info := attr(nil, unix.IFLA_INFO_KIND, []byte("macvlan"))
	info = attr(info, unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, data)
	attrs = attr(attrs, unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info)
	return addTaggedLink(name, alias, attrs)
}

// AddDummy creates a dummy interface in the down state.
func AddDummy(name string) (*net.Interface, error) {
	attrs := attr(nil, unix.IFLA_IFNAME, append([]byte(name), 0))
	info := attr(nil, unix.IFLA_INFO_KIND, []byte("dummy"))
	attrs = attr(attrs, unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info)
	return addTaggedLink(name, DummyAlias(name), attrs)
}

// Linux applies IFLA_IFALIAS on link updates. Set it before exposing
// the new interface and roll back the creation if the update fails.
func addTaggedLink(name, alias string, attrs []byte) (*net.Interface, error) {
	m := unix.IfInfomsg{Family: unix.AF_UNSPEC}
	if err := request(unix.RTM_NEWLINK, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, msgBytes(&m), attrs); err != nil {
		return nil, err
	}
	link, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if err := setLink(0, link.Index, 0, attr(nil, unix.IFLA_IFALIAS, append([]byte(alias), 0))); err != nil {
		return nil, errors.Join(err, DelLink(link.Index))
	}
	return link, nil
}

// DelLink deletes interface index (one of ours).
func DelLink(index int) error {
	m := unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: int32(index)}
	return request(unix.RTM_DELLINK, unix.NLM_F_ACK, msgBytes(&m), nil)
}

// IfConfig is what the program set on one of its own interfaces: Set
// keeps exactly the given addresses and routes there.
type IfConfig struct {
	Index int

	mu           sync.Mutex
	fd           int // a netlink socket of the interface's namespace; 0: one per request
	plan         ifplan.State
	promotionErr error
}

// Bind keeps a netlink socket opened now, in the calling thread's network
// namespace (the interface's), for every later Set: Set may then run on
// any goroutine. Close releases it.
func (c *IfConfig) Bind() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Index <= 0 || c.fd != 0 {
		return fs.ErrInvalid
	}
	fd, err := socket()
	if err != nil {
		return err
	}
	c.fd = fd
	return nil
}

// Close releases the socket of Bind.
func (c *IfConfig) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd > 0 {
		_ = unix.Close(c.fd)
		c.fd = -1
	}
}

// SocketMTU reads the MTU in the socket's network namespace. Resolve
// the index on the same descriptor so renaming an interface is harmless.
func SocketMTU(fd, index int) int {
	var ifr unix.Ifreq
	ifr.SetUint32(uint32(index))
	if unix.IoctlIfreq(fd, unix.SIOCGIFNAME, &ifr) != nil || unix.IoctlIfreq(fd, unix.SIOCGIFMTU, &ifr) != nil {
		return 0
	}
	return int(ifr.Uint32())
}

// MTU reads the current MTU of this interface in its bound namespace.
func (c *IfConfig) MTU() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return 0
	}
	return SocketMTU(c.fd, c.Index)
}

// SetMTU updates this interface through its bound namespace socket.
func (c *IfConfig) SetMTU(mtu int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return net.ErrClosed
	}
	return setMTU(c.fd, c.Index, mtu)
}

// Set sets exactly addrs and routes on the interface (and only on it): it
// adds the new ones and deletes the ones it set before and no longer
// wants (ifplan). Routes are created exclusively: a route of the same
// prefix elsewhere in the main table is an error, never replaced.
// An IPv4 address gets its subnet broadcast address, and the kernel adds
// the address's link route.
func (c *IfConfig) Set(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return tunx.Applied{}, net.ErrClosed
	}
	return c.plan.Set(ifOps{fd: c.fd, index: c.Index}, version, addrs, routes)
}

// PromoteSecondaries prevents Linux from deleting all IPv4 aliases on
// removal of their primary address. A read-only procfs only prevents
// switches that actually require this setting.
func (c *IfConfig) PromoteSecondaries(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.promotionErr = SetIfSysctl("ipv4", name, "promote_secondaries", "1")
}

// Switch uses the bound socket throughout the commit and rollback.
func (c *IfConfig) Switch(dns ifplan.DNSOps, version uint64, plans ...tunx.Plan) (tunx.Applied, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return tunx.Applied{}, net.ErrClosed
	}
	return c.plan.Switch(ifOps{fd: c.fd, index: c.Index, promotionErr: c.promotionErr}, dns, version, plans...)
}

// ClosePlan releases DNS while the interface is still present.
func (c *IfConfig) ClosePlan(dns ifplan.DNSOps) error { return c.plan.Close(dns) }

// ReadConfig verifies this interface's addresses and exact owned routes.
func (c *IfConfig) ReadConfig() ([]netip.Prefix, []tunx.Route, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return nil, nil, net.ErrClosed
	}
	return c.plan.ReadConfig(ifOps{fd: c.fd, index: c.Index})
}

// OwnedRoutes returns the address and route entries Set still owns after
// its last call, including partial configuration.
func (c *IfConfig) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) {
	return c.plan.Owned()
}

// AddressStates reads all addresses on this interface in its bound namespace.
// Each value reports completed DAD and a positive preferred and valid lifetime.
func (c *IfConfig) AddressStates() (map[netip.Prefix]bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd <= 0 {
		return nil, net.ErrClosed
	}
	return inspectAddrs(c.fd, c.Index)
}

// ifOps are the rtnetlink operations of ifplan on one interface.
type ifOps struct {
	fd, index    int
	promotionErr error
}

func (o ifOps) checkAliases(a netip.Prefix) error {
	if o.promotionErr == nil || !a.Addr().Is4() || a.Bits() == 32 {
		return nil
	}
	addrs, err := inspectAddrs(o.fd, o.index)
	if err != nil {
		return err
	}
	for other := range addrs {
		if other != a && other.Masked() == a.Masked() {
			return o.promotionErr
		}
	}
	return nil
}

func (o ifOps) AddAddr(a netip.Prefix) error {
	if err := o.checkAliases(a); err != nil {
		return err
	}
	return addrReq(o.fd, unix.RTM_NEWADDR, o.index, a)
}
func (o ifOps) DelAddr(a netip.Prefix) error {
	if err := o.checkAliases(a); err != nil {
		return err
	}
	return addrReq(o.fd, unix.RTM_DELADDR, o.index, a)
}

// AddRoute adds r where nothing else routes its prefix. That of a multicast
// group goes behind those of other interfaces.
func (o ifOps) AddRoute(r tunx.Route) error {
	if r.Dst.Addr().IsMulticast() {
		return sendRoute(o.fd, unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_APPEND, o.index, r)
	}
	return routeReq(o.fd, unix.RTM_NEWROUTE, o.index, r)
}

func (o ifOps) DelRoute(r tunx.Route) error { return routeReq(o.fd, unix.RTM_DELROUTE, o.index, r) }

func family(a netip.Addr) uint8 {
	if a.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func addrReq(fd int, typ uint16, index int, a netip.Prefix) error {
	m := unix.IfAddrmsg{Family: family(a.Addr()), Prefixlen: uint8(a.Bits()), Index: uint32(index)}
	ip := a.Addr().AsSlice()
	attrs := attr(nil, unix.IFA_LOCAL, ip)
	attrs = attr(attrs, unix.IFA_ADDRESS, ip)
	if a.Addr().Is4() && a.Bits() < 31 {
		b := a.Addr().As4()
		v := binary.BigEndian.Uint32(b[:]) | (1<<(32-a.Bits()) - 1)
		binary.BigEndian.PutUint32(b[:], v)
		attrs = attr(attrs, unix.IFA_BROADCAST, b[:])
	}
	flags := uint16(unix.NLM_F_ACK)
	if typ == unix.RTM_NEWADDR {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
		if a.Addr().Is6() {
			// An L3 address comes from the authoritative pool. On L2 the
			// caller probes assigned/static addresses on the LAN before
			// installation. SLAAC addresses, including their DAD, remain
			// entirely kernel-managed. Without NODAD the kernel adds a
			// manually configured address
			// as tentative and clears that from a work queue after the ACK,
			// so a socket bound or connected right after Set fails with
			// EADDRNOTAVAIL until the queue runs (even with accept_dad=0).
			m.Flags = unix.IFA_F_NODAD
			attrs = attr(attrs, unix.IFA_FLAGS, binary.NativeEndian.AppendUint32(nil, unix.IFA_F_NODAD))
		}
	}
	return requestOn(fd, typ, flags, msgBytes(&m), attrs)
}

func (o ifOps) ReplaceRoute(r tunx.Route) error {
	// Only an observed owned route can enter this path. Omit CREATE
	// so a vanished route is reported to the transaction.
	return sendRoute(o.fd, unix.RTM_NEWROUTE, unix.NLM_F_REPLACE, o.index, r)
}

func routeReq(fd int, typ uint16, index int, route tunx.Route) error {
	var flags uint16
	if typ == unix.RTM_NEWROUTE {
		flags = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return sendRoute(fd, typ, flags, index, route)
}

func sendRoute(fd int, typ, flags uint16, index int, route tunx.Route) error {
	r := route.Dst
	m := unix.RtMsg{Family: family(r.Addr()), Dst_len: uint8(r.Bits()), Table: unix.RT_TABLE_MAIN,
		Protocol: unix.RTPROT_STATIC, Scope: unix.RT_SCOPE_LINK, Type: unix.RTN_UNICAST}
	attrs := attr(nil, unix.RTA_DST, r.Addr().AsSlice())
	attrs = attrU32(attrs, unix.RTA_OIF, uint32(index))
	flags |= unix.NLM_F_ACK
	if route.Src.IsValid() {
		attrs = attr(attrs, unix.RTA_PREFSRC, route.Src.AsSlice())
	}
	return requestOn(fd, typ, flags, msgBytes(&m), attrs)
}

func attrU32(b []byte, typ uint16, v uint32) []byte {
	x := make([]byte, 4)
	ne.PutUint32(x, v)
	return attr(b, typ, x)
}

// attr appends one rtattr.
func attr(b []byte, typ uint16, v []byte) []byte {
	n := unix.SizeofRtAttr + len(v)
	h := make([]byte, unix.SizeofRtAttr)
	ne.PutUint16(h[0:2], uint16(n))
	ne.PutUint16(h[2:4], typ)
	b = append(b, h...)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func socket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	// Zero is the per-request socket sentinel when standard input is closed.
	if fd == 0 {
		fd, err = unix.FcntlInt(0, unix.F_DUPFD_CLOEXEC, 1)
		_ = unix.Close(0)
		if err != nil {
			return 0, err
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return 0, err
	}
	return fd, nil
}

// request sends one rtnetlink request on a new socket of the calling
// thread's namespace and waits for its ack.
func request(typ, flags uint16, body, attrs []byte) error {
	return requestOn(0, typ, flags, body, attrs)
}

// requestOn is request on socket fd (0: a new one). Requests on one
// socket are serialized by the caller (IfConfig's lock).
func requestOn(fd int, typ, flags uint16, body, attrs []byte) error {
	if fd <= 0 {
		var err error
		if fd, err = socket(); err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
	}
	if err := sendRequest(fd, typ, flags, body, attrs); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
				if code := int32(ne.Uint32(m.Data[0:4])); code != 0 {
					return unix.Errno(-code)
				}
				return nil
			}
		}
	}
}

func sendRequest(fd int, typ, flags uint16, body, attrs []byte) error {
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body)+len(attrs))
	msg = append(msg, body...)
	for len(msg)%4 != 0 {
		msg = append(msg, 0)
	}
	msg = append(msg, attrs...)
	ne.PutUint32(msg[0:4], uint32(len(msg)))
	ne.PutUint16(msg[4:6], typ)
	ne.PutUint16(msg[6:8], flags|unix.NLM_F_REQUEST)
	ne.PutUint32(msg[8:12], 1)
	return unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
