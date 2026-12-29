//go:build linux

package l2drv

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
	"github.com/djylb/tunx/pkt"
)

// canTAP is the precondition of every L2 device here.
func canTAP() error {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return errors.New("tunx: no /dev/net/tun: load the tun module or pass the device to the container")
	}
	if !rtnl.HasCap(rtnl.CapNetAdmin) {
		return errors.New("tunx: no CAP_NET_ADMIN: run as root or grant it (setcap cap_net_admin+ep, container --cap-add NET_ADMIN)")
	}
	return nil
}

// detect: TAPs and attachments need /dev/net/tun and CAP_NET_ADMIN;
// each configured attachment is then probed.
func detect(d *Driver) tunx.Caps {
	var c tunx.Caps
	if err := canTAP(); err != nil {
		c.WhyTAP = append(c.WhyTAP, err.Error())
		return c
	}
	c.TAP = true
	for _, a := range d.at {
		if err := a.Detect(); err != nil {
			c.WhyAttach = append(c.WhyAttach, string(a.Kind())+": "+err.Error())
			continue
		}
		c.Attach = append(c.Attach, a.Kind())
	}
	return c
}

func attachers(c Config) []tunx.Attacher {
	var out []tunx.Attacher
	if wants(c, tunx.AttachBridge) {
		bc := c
		if bc.Bridge == "" && wants(c, tunx.AttachMACVLAN) {
			bc.Bridge = bc.Parent
		}
		out = append(out, &bridge{c: bc})
	}
	if wants(c, tunx.AttachMACVLAN) {
		out = append(out, &macvlan{c: c})
	}
	return out
}

// tap is a TAP interface of ours: one frame per Read/Write.
type tap struct {
	f    *os.File
	name string
	mac  net.HardwareAddr
	conf rtnl.IfConfig
}

// newTAP creates TAP name (a %d is numbered by the kernel) with mac and
// mtu, down.
func newTAP(name string, mac net.HardwareAddr, mtu int) (*tap, error) {
	if err := canTAP(); err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	t := &tap{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: ifr.Name(), mac: mac}
	ifi, err := net.InterfaceByName(t.name)
	if err == nil {
		t.conf.Index = ifi.Index
		err = t.conf.Bind()
	}
	if err == nil {
		err = rtnl.SetMAC(ifi.Index, mac)
	}
	if err == nil {
		err = rtnl.SetMTU(ifi.Index, mtu)
	}
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

func (t *tap) Read(b []byte) (int, error)  { return t.f.Read(b) }
func (t *tap) Write(b []byte) (int, error) { return t.f.Write(b) }
func (t *tap) MTU() int                    { return t.conf.MTU() }
func (t *tap) SetMTU(mtu int) error        { return t.conf.SetMTU(mtu) }
func (t *tap) Layer() tunx.Layer           { return tunx.L2 }
func (t *tap) MAC() net.HardwareAddr       { return t.mac }
func (t *tap) Name() string                { return t.name }
func (t *tap) Close() error                { t.conf.Close(); return t.f.Close() } // the kernel removes a non-persistent TAP
func (t *tap) Configure(version uint64, a []netip.Prefix, r []tunx.Route) (tunx.Applied, error) {
	return t.conf.Set(version, a, r)
}

// AddressStates reads this TAP’s addresses and their DAD and lifetime status.
func (t *tap) AddressStates() (map[netip.Prefix]bool, error) { return t.conf.AddressStates() }

// openTAP creates a TAP with the requested MAC, MTU and address configuration.
func openTAP(c tunx.TapConfig) (tunx.Device, error) {
	if len(c.MAC) != 6 || c.MTU < 68 || c.MTU > 65535 {
		return nil, errors.New("tunx: a TAP needs a MAC and an mtu")
	}
	t, err := newTAP(c.Name, c.MAC, c.MTU)
	if err != nil {
		return nil, err
	}
	if c.Static {
		if err := rtnl.SetIfSysctl("ipv6", t.name, "accept_ra", "0"); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = t.Close()
			return nil, err
		}
	} else {
		_ = rtnl.SetIfSysctl("ipv6", t.name, "accept_ra", "2")
	}
	_ = rtnl.SetIfSysctl("ipv6", t.name, "accept_ra_defrtr", "0")
	if err := rtnl.LinkUp(t.conf.Index); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// bridge attaches one shared TAP to an existing bridge with hairpin mode off.
type bridge struct {
	vid uint16
	c   Config
	mu  sync.Mutex
	t   *tap
}

func (*bridge) Kind() tunx.Attach { return tunx.AttachBridge }
func (*bridge) Shared() bool      { return true }

// name resolves the bridge: configured, else br-lan, else the default
// route's interface when it is a bridge or enslaved to one.
func (b *bridge) name() (string, error) {
	name := b.c.Bridge
	if name == "" {
		name = "br-lan"
	}
	ok, err := rtnl.IsBridge(name)
	if err != nil {
		return "", err
	}
	if ok {
		return name, nil
	}
	if b.c.Bridge != "" {
		return "", fmt.Errorf("tunx: %s is not a bridge, select an existing bridge or use automatic attachment", name)
	}
	d, err := rtnl.DefaultRouteIf()
	if err != nil {
		return "", err
	}
	if d != "" {
		if ok, err := rtnl.IsBridge(d); err != nil || ok {
			return d, err
		}
		m, err := rtnl.Master(d)
		if err != nil {
			return "", err
		}
		if m != "" {
			if ok, err := rtnl.IsBridge(m); err != nil || ok {
				return m, err
			}
		}
	}
	return "", errors.New("tunx: no bridge found: specify the bridge interface")
}

func (b *bridge) Detect() error { _, err := b.name(); return err }

// MTU is the bridge's current MTU (the TAP takes it: the bridge's MTU
// never changes).
func (b *bridge) MTU() (int, error) {
	n, err := b.name()
	if err != nil {
		return 0, err
	}
	return rtnl.ReadInt("/sys/class/net/" + n + "/mtu")
}

// Open creates the shared TAP in the bridge: MAC fe:…, IPv6 off, no
// address, hairpin off.
func (b *bridge) Open(net.HardwareAddr) (tunx.Device, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.t != nil {
		return b.t, nil
	}
	br, err := b.name()
	if err != nil {
		return nil, err
	}
	mtu, err := b.MTU()
	if err != nil {
		return nil, err
	}
	bi, err := net.InterfaceByName(br)
	if err != nil {
		return nil, err
	}
	mac, err := tunx.RandomMAC(rand.Reader)
	if err != nil {
		return nil, err
	}
	t, err := newTAP(b.c.Prefix+"b%d", mac, mtu)
	if err != nil {
		return nil, err
	}
	_ = rtnl.SetIfSysctl("ipv6", t.name, "disable_ipv6", "1")
	err = rtnl.SetMaster(t.conf.Index, bi.Index)
	if err == nil {
		var enabled bool
		enabled, err = filtering(br)
		if err == nil && enabled {
			err = rtnl.BridgePortVLANs(bi.Index, t.conf.Index, b.vid)
		}
	}
	if err == nil {
		_ = os.WriteFile("/sys/class/net/"+t.name+"/brport/hairpin_mode", []byte("0"), 0)
		err = rtnl.LinkUp(t.conf.Index)
	}
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	b.t = t
	return t, nil
}

func (b *bridge) Close() error {
	b.mu.Lock()
	t := b.t
	b.t = nil
	b.mu.Unlock()
	if t != nil {
		return t.Close()
	}
	return nil
}

// macvlan is the macvlan attachment: a private sub-interface of the
// parent per access MAC, with that MAC.
type macvlan struct {
	c      Config
	member bool
	mu     sync.Mutex
	ports  map[*rawPort]struct{}
}

func (*macvlan) Kind() tunx.Attach { return tunx.AttachMACVLAN }
func (*macvlan) Shared() bool      { return false }

func (m *macvlan) parent() (*net.Interface, error) {
	name := m.c.Parent
	if name == "" {
		var err error
		name, err = rtnl.DefaultRouteIf()
		if err != nil {
			return nil, err
		}
		if name == "" {
			return nil, errors.New("tunx: no parent interface: specify the macvlan parent")
		}
	}
	return net.InterfaceByName(name)
}

// IPMember gives a named IP endpoint a private port where possible.
// Only IP endpoints can share the LAN MAC. A frame switch must never
// receive this port because it forwards arbitrary Ethernet frames.
func (d *Driver) IPMember(iface string) tunx.Attacher {
	return &macvlan{c: Config{Prefix: d.c.Prefix, Kind: tunx.AttachMACVLAN, Parent: iface}, member: true}
}

func (m *macvlan) link() (*net.Interface, bool, error) {
	ifi, err := m.parent()
	if err != nil {
		return nil, false, err
	}
	reason, err := rtnl.MACConstraint(ifi.Index)
	if err != nil {
		return nil, false, err
	}
	// ipvlan demultiplexes unicast by kernel-assigned IP. A raw
	// socket on the child cannot receive replies for a userspace lease.
	if reason == "ipvlan" {
		return nil, false, fmt.Errorf("tunx: ipvlan interface %s receives only assigned IP addresses, use subnet forwarding with a return route", ifi.Name)
	}
	if reason == "" && rtnl.Wireless(ifi.Name) {
		reason = "wireless"
	}
	if reason == "" {
		return ifi, false, nil
	}
	if m.member && ethernetLAN(ifi) {
		return ifi, true, nil
	}
	return nil, false, fmt.Errorf("tunx: %s (%s) cannot host a private macvlan, use a LAN address or subnet forwarding", ifi.Name, reason)
}

func (m *macvlan) Detect() error {
	ifi, single, err := m.link()
	if err != nil || single {
		return err
	}
	if _, err = os.Stat("/sys/module/macvlan"); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mac, err := tunx.RandomMAC(rand.Reader)
	if err != nil {
		return err
	}
	probe, err := m.create(ifi, mac)
	if err != nil {
		return fmt.Errorf("tunx: probe macvlan: %w", err)
	}
	return rtnl.DelLink(probe.Index)
}

func macvlanAlias(c Config) string { return "tunx:macvlan:" + c.Prefix }

func sweepMacvlans(c Config) error { return rtnl.DeleteTaggedLinks("macvlan", macvlanAlias(c)) }

// create retries name collisions without deriving a link identity from MAC bits.
func (m *macvlan) create(parent *net.Interface, mac net.HardwareAddr) (*net.Interface, error) {
	for {
		name := m.c.Prefix + "m" + strings.ToLower(rand.Text()[:8])
		link, err := rtnl.AddMacvlan(name, macvlanAlias(m.c), parent.Index, mac, parent.MTU)
		if errors.Is(err, unix.EEXIST) {
			if _, lookupErr := net.InterfaceByName(name); lookupErr == nil {
				continue
			}
		}
		if err != nil {
			return nil, fmt.Errorf("tunx: macvlan %s: %w", name, err)
		}
		return link, nil
	}
}

// OpenBroadcast receives discovery before either site has learned a
// remote MAC and can create its first private macvlan port.
func (m *macvlan) OpenBroadcast() (tunx.Device, error) {
	parent, err := m.parent()
	if err != nil {
		return nil, err
	}
	return m.track(newRawPort(parent, memberLANPort))
}

func (m *macvlan) MTU() (int, error) {
	ifi, err := m.parent()
	if err != nil {
		return 0, err
	}
	return ifi.MTU, nil
}

// Open creates the sub-interface of mac (MTU of the parent, IPv6 off, no
// address, no ARP answers) and a raw port on it; closing the port deletes
// it.
func (m *macvlan) Open(mac net.HardwareAddr) (tunx.Device, error) {
	if len(mac) != 6 {
		return nil, errors.New("tunx: macvlan needs the access MAC")
	}
	parent, single, err := m.link()
	if err != nil {
		return nil, err
	}
	if single {
		return m.track(newRawPort(parent, memberLANPort))
	}
	ifi, err := m.create(parent, mac)
	if errors.Is(err, unix.EBUSY) {
		if m.member {
			return m.track(newRawPort(parent, memberLANPort))
		}
		return nil, fmt.Errorf("tunx: %s is busy, use a LAN address or subnet forwarding: %w", parent.Name, err)
	}
	if err != nil {
		return nil, err
	}
	name := ifi.Name
	if err = rtnl.SetIfSysctl("ipv6", name, "disable_ipv6", "1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = rtnl.DelLink(ifi.Index)
		return nil, err
	}
	// The host must not answer ARP for its own addresses on the access
	// MAC's port (Linux answers for any local address on any interface).
	if err = rtnl.SetIfSysctl("ipv4", name, "arp_ignore", "8"); err != nil {
		_ = rtnl.DelLink(ifi.Index)
		return nil, err
	}
	// Up before the bind: a packet socket bound to a down interface gets
	// a pending ENETDOWN that its first read or write returns, and a
	// reader that sees it stops for good.
	if err = rtnl.LinkUp(ifi.Index); err != nil {
		_ = rtnl.DelLink(ifi.Index)
		return nil, err
	}
	return m.track(newRawPort(ifi, macvlanPort))
}

func (m *macvlan) track(p *rawPort, err error) (tunx.Device, error) {
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.ports == nil {
		m.ports = map[*rawPort]struct{}{}
	}
	m.ports[p] = struct{}{}
	p.onClose = func() { m.mu.Lock(); delete(m.ports, p); m.mu.Unlock() }
	m.mu.Unlock()
	return p, nil
}

func (m *macvlan) Close() error {
	m.mu.Lock()
	ps := make([]*rawPort, 0, len(m.ports))
	for p := range m.ports {
		ps = append(ps, p)
	}
	m.mu.Unlock()
	for _, p := range ps {
		_ = p.Close()
	}
	return nil
}

func htons(v uint16) uint16 { return binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, v)) }

type portUse uint8

const (
	macvlanPort   portUse = iota // owns the link
	vlanLANPort                  // shared VLAN interface, receives all remote MACs
	memberLANPort                // receives IP and neighbor traffic on the existing LAN
	proxyLANPort                 // receives incoming ARP and ND
	hostLANPort                  // observes outgoing local service frames
)

// rawPort is an AF_PACKET socket bound to an interface identity and direction.
type rawPort struct {
	f       *os.File
	rc      syscall.RawConn
	ifi     *net.Interface
	use     portUse
	once    sync.Once
	onClose func()
}

func newRawPort(ifi *net.Interface, use portUse) (*rawPort, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		if use == macvlanPort {
			_ = rtnl.DelLink(ifi.Index)
		}
		return nil, err
	}
	if use != hostLANPort {
		_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		_ = unix.Close(fd)
		if use == macvlanPort {
			_ = rtnl.DelLink(ifi.Index)
		}
		return nil, err
	}
	p := &rawPort{f: os.NewFile(uintptr(fd), "packet:"+ifi.Name), ifi: ifi, use: use}
	if p.rc, err = p.f.SyscallConn(); err != nil {
		_ = p.Close()
		return nil, err
	}
	// Both proxy NDP and private macvlan userspace addresses must hear
	// solicitations for groups the kernel IP stack has never joined.
	mr := unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_ALLMULTI}
	if use == vlanLANPort {
		mr.Type = unix.PACKET_MR_PROMISC
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		_ = p.Close()
		return nil, err
	}
	if use == hostLANPort {
		prog := unix.SockFprog{Len: uint16(len(hostServiceFilter)), Filter: &hostServiceFilter[0]}
		err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	} else {
		err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mr)
	}
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

func (p *rawPort) Read(b []byte) (int, error) {
	for {
		var n, oobn, flags int
		var oob [64]byte
		var from unix.Sockaddr
		var rerr error
		err := p.rc.Read(func(fd uintptr) bool {
			n, oobn, flags, from, rerr = unix.Recvmsg(int(fd), b, oob[:], 0)
			return rerr != unix.EAGAIN
		})
		if err == nil {
			err = rerr
		}
		if err != nil {
			return 0, err
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Ifindex != p.ifi.Index || (ll.Pkttype == unix.PACKET_OUTGOING) != (p.use == hostLANPort) {
			continue // check direction even on kernels before PACKET_IGNORE_OUTGOING
		}
		if flags&unix.MSG_TRUNC != 0 {
			return 0, io.ErrShortBuffer
		}
		if flags&unix.MSG_CTRUNC != 0 {
			continue
		}
		hdr, aux, _, err := unix.ParseOneSocketControlMessage(oob[:oobn])
		if err != nil || hdr.Level != unix.SOL_PACKET || hdr.Type != unix.PACKET_AUXDATA || len(aux) < 20 {
			continue
		}
		status := binary.NativeEndian.Uint32(aux)
		if status&unix.TP_STATUS_CSUMNOTREADY != 0 && !pkt.FinishPartialChecksum(b[:n]) {
			continue
		}
		// An accelerated VLAN tag arrives out of band. Restore it before
		// policy or frame forwarding sees the Ethernet header.
		if status&unix.TP_STATUS_VLAN_VALID != 0 {
			if n+4 > len(b) {
				return 0, io.ErrShortBuffer
			}
			if n < pkt.EthHeader {
				continue
			}
			tag := uint16(pkt.EtherVLAN)
			if status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
				tag = binary.NativeEndian.Uint16(aux[18:])
			}
			copy(b[16:n+4], b[12:n])
			binary.BigEndian.PutUint16(b[12:], tag)
			binary.BigEndian.PutUint16(b[14:], binary.NativeEndian.Uint16(aux[16:]))
			n += 4
		}
		return n, nil
	}
}

func (p *rawPort) Write(b []byte) (int, error) {
	var n int
	var werr error
	err := p.rc.Write(func(fd uintptr) bool {
		n, werr = unix.Write(int(fd), b)
		return werr != unix.EAGAIN
	})
	if err == nil {
		err = werr
	}
	return n, err
}

func (p *rawPort) MTU() int {
	var mtu int
	if err := p.rc.Control(func(fd uintptr) { mtu = rtnl.SocketMTU(int(fd), p.ifi.Index) }); err != nil {
		return 0
	}
	return mtu
}
func (p *rawPort) Layer() tunx.Layer     { return tunx.L2 }
func (p *rawPort) MAC() net.HardwareAddr { return p.ifi.HardwareAddr }
func (p *rawPort) Name() string          { return p.ifi.Name }

func (p *rawPort) Close() error {
	var err error
	p.once.Do(func() {
		err = p.f.Close()
		if p.use == macvlanPort {
			_ = rtnl.DelLink(p.ifi.Index)
		}
		if p.onClose != nil {
			p.onClose()
		}
	})
	return err
}

func (t *tap) Index() int { return t.conf.Index }

func (t *tap) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) { return t.conf.OwnedRoutes() }
