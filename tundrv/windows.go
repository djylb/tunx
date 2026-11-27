//go:build windows

package tundrv

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

// detect: Wintun needs an elevated process and a loadable wintun.dll; a
// family forwards when it is on for at least one interface of the host
// (Set-NetIPInterface -Forwarding Enabled, or IPEnableRouter for IPv4;
// never turned on here).
func detect() tunx.Caps {
	var c tunx.Caps
	if !windows.GetCurrentProcessToken().IsElevated() {
		c.WhyTUN = append(c.WhyTUN, "not elevated: run with administrator privileges")
		return c
	}
	if err := loadWintun(); err != nil {
		c.WhyTUN = append(c.WhyTUN, err.Error())
		return c
	}
	c.TUN = true
	if on, _ := hostForwards(windows.AF_INET); !on {
		c.NoFwd4 = "IPv4 forwarding is off on every interface: enable it on the LAN interface (Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled, or IPEnableRouter) and route the pool to this host"
	}
	if on, _ := hostForwards(windows.AF_INET6); !on {
		c.NoFwd6 = "IPv6 forwarding is off on every interface: enable it on the LAN interface (Set-NetIPInterface -AddressFamily IPv6 -Forwarding Enabled) and route the pool to this host"
	}
	return c
}

// Interface types not counted as the host forwarding (netioapi/ipifcons.h).
const (
	ifTypeLoopback = 24
	ifTypeVirtual  = 53 // Wintun and other software tunnels, ours included
)

// ptrOf is p as the untyped pointer the iphlpapi calls take: the one place
// the adapter code converts to unsafe.Pointer. The callers pass pointers to
// live structs of x/sys/windows and use the result at once, in the call.
func ptrOf[T any](p *T) unsafe.Pointer {
	return unsafe.Pointer(p) //nolint:gosec // G103: the argument of a Win32 call, converted where the call is made
}

// initRow runs an Initialize*Entry procedure of iphlpapi on row: they
// return nothing, so neither the result nor the error means anything.
func initRow[T any](p *windows.LazyProc, row *T) {
	_, _, e := p.Call(uintptr(ptrOf(row)))
	_ = e
}

// ifaceRows is the rows of an interface table that GetIpInterfaceTable
// returned (a C array of NumEntries rows behind Table).
func ifaceRows(t *windows.MibIpInterfaceTable) []windows.MibIpInterfaceRow {
	return unsafe.Slice(&t.Table[0], t.NumEntries) //nolint:gosec // G103: NumEntries rows follow Table in the block the system returned
}

// hostForwards reports whether some interface of family other than
// loopback and software tunnels forwards.
func hostForwards(family uint16) (bool, error) {
	var t *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(family, &t); err != nil {
		return false, err
	}
	defer windows.FreeMibTable(ptrOf(t))
	for _, r := range ifaceRows(t) {
		typ := r.InterfaceLuid >> 48
		if typ != ifTypeLoopback && typ != ifTypeVirtual && r.ForwardingEnabled != 0 {
			return true, nil
		}
	}
	return false, nil
}

// create opens a Wintun adapter named c.Name (its %d numbered past the
// existing interfaces) with a GUID derived from that name.
func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) {
	if err := loadWintun(); err != nil {
		return nil, err
	}
	name := numbered(c.Name, func(n string) bool { _, err := net.InterfaceByName(n); return err == nil })
	d1, d2, d3, d4 := stableGUID(dr.GUIDNamespace, name)
	return tun.CreateTUNWithRequestedGUID(name, &windows.GUID{Data1: d1, Data2: d2, Data3: d3, Data4: d4}, c.MTU)
}

// wintunName is the module name wintun's loader and ours resolve.
const wintunName = "wintun.dll"

// loadWintun makes wintun.dll loaded in this process, so that the wintun
// package's own lazy load (application directory, then System32)
// resolves to it: the build's embedded copy, written to and verified in
// the user cache directory; or else the one next to the executable or in
// System32. Nothing is downloaded.
func loadWintun() error {
	name, _ := windows.UTF16PtrFromString(wintunName)
	var h windows.Handle
	if windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, name, &h) == nil {
		return nil
	}
	dll, sum, err := embeddedWintun()
	if err != nil {
		return err
	}
	if dll != nil {
		return loadEmbedded(dll, sum)
	}
	if _, err := windows.LoadLibraryEx(wintunName, 0, windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		return errNoWintun
	}
	return nil
}

// errNoWintun: a build without an embedded wintun.dll found none next to
// the executable or in System32.
var errNoWintun = errors.New("tunx: wintun.dll not found: put the signed wintun.dll of this CPU (wintun.net) next to the executable, or use a release build")

// embeddedWintun is the build's wintun.dll and its pinned SHA-256 (nil:
// none embedded); an embedded copy that does not match is an error.
func embeddedWintun() ([]byte, string, error) {
	dll, err := wintunFS.ReadFile(wintunDir + "/" + wintunName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	s, err := wintunFS.ReadFile(wintunDir + "/" + wintunName + ".sha256")
	if err != nil {
		return nil, "", err
	}
	sum := strings.TrimSpace(string(s))
	if h := sha256.Sum256(dll); hex.EncodeToString(h[:]) != sum {
		return nil, "", errors.New("tunx: embedded wintun.dll does not match its pinned SHA-256")
	}
	return dll, sum, nil
}

// loadEmbedded writes dll to <user cache>/tunx-wintun-<sum prefix>/ when
// it is missing or differs, then loads it by full path while holding a
// read handle that denies writers, after verifying its hash through that
// handle: what is loaded is what was verified, wherever the file lives.
func loadEmbedded(dll []byte, sum string) error {
	base, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "tunx-wintun-"+sum[:16])
	path := filepath.Join(dir, wintunName)
	if f, oerr := openDenyWrite(path); oerr == nil {
		ok := hashOf(f) == sum
		if ok {
			defer func() { _ = f.Close() }()
			return loadPath(path)
		}
		_ = f.Close()
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err = os.WriteFile(path, dll, 0o600); err != nil {
		return err
	}
	f, err := openDenyWrite(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if hashOf(f) != sum {
		return errors.New("tunx: wintun.dll at " + path + " changed while being written")
	}
	return loadPath(path)
}

// openDenyWrite opens path for reading, sharing it with readers only.
func openDenyWrite(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func hashOf(f *os.File) string {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func loadPath(path string) error {
	if _, err := windows.LoadLibraryEx(path, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH); err != nil {
		return errors.New("tunx: load " + path + ": " + err.Error())
	}
	return nil
}

// platform is the adapter's LUID and what Configure set on it.
type platform struct {
	index int
	luid  uint64
	plan  ifplan.State
}

// IP Helper calls x/sys does not wrap (netioapi.h).
var (
	iphlpapi                            = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeUnicastIPAddressEntry = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIPAddressEntry     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIPAddressEntry     = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitializeIPForwardEntry        = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIPForwardEntry2           = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIPForwardEntry2           = iphlpapi.NewProc("DeleteIpForwardEntry2")
	procSetIPInterfaceEntry             = iphlpapi.NewProc("SetIpInterfaceEntry")
)

func call(p *windows.LazyProc, arg unsafe.Pointer) error {
	if r, _, _ := p.Call(uintptr(arg)); r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// init sets the adapter's IP interfaces: the MTU (Wintun's own setting is
// only reported), no duplicate address detection or router discovery,
// and for a forwarding device forwarding on the families the host
// forwards. Only this adapter is changed.
func (p *platform) init(x *dev, c tunx.TunConfig) error {
	nt, ok := x.d.(*tun.NativeTun)
	if !ok {
		return errors.New("tunx: not a Wintun device")
	}
	p.luid = nt.LUID()
	return p.ipInterfaces(func(row *windows.MibIpInterfaceRow) error {
		p.index = int(row.InterfaceIndex)
		row.DadTransmits, row.RouterDiscoveryBehavior = 0, 0 // RouterDiscoveryDisabled
		row.ForwardingEnabled = 0
		if c.Forward {
			if on, _ := hostForwards(row.Family); on {
				row.ForwardingEnabled = 1
			}
		}
		return writeMTU(row, c.MTU)
	})
}

// ipInterfaces visits each enabled family of the same adapter.
func (p *platform) ipInterfaces(visit func(*windows.MibIpInterfaceRow) error) error {
	found := false
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: p.luid}
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			if errors.Is(err, windows.ERROR_NOT_FOUND) {
				continue
			}
			return err
		}
		found = true
		if err := visit(&row); err != nil {
			return err
		}
	}
	if !found {
		return windows.ERROR_NOT_FOUND
	}
	return nil
}

func writeMTU(row *windows.MibIpInterfaceRow, mtu int) error {
	row.NlMtu = uint32(mtu)
	if row.Family == windows.AF_INET {
		row.SitePrefixLength = 0 // must be 0 for IPv4 on a set
	}
	return call(procSetIPInterfaceEntry, ptrOf(row))
}

func (p *platform) setMTU(mtu int) error {
	return p.ipInterfaces(func(row *windows.MibIpInterfaceRow) error { return writeMTU(row, mtu) })
}

func (x *dev) MTU() int {
	var mtu uint32
	if err := x.plat.ipInterfaces(func(row *windows.MibIpInterfaceRow) error {
		if mtu != 0 && row.NlMtu != mtu {
			return errors.New("tunx: MTUs of the adapter's address families differ")
		}
		mtu = row.NlMtu
		return nil
	}); err != nil {
		return 0
	}
	return int(mtu)
}

// close: Windows removes the adapter's addresses and routes with it.
func (p *platform) close() {}

// Configure sets exactly addrs and routes on this adapter (and only on
// it).
func (x *dev) Configure(version uint64, addrs, routes []netip.Prefix) (tunx.Applied, error) {
	return x.plat.plan.Set(winOps{luid: x.plat.luid}, version, addrs, routes)
}

// winOps are the ifplan operations on one adapter (by LUID).
type winOps struct{ luid uint64 }

func (o winOps) Inspect() (ifplan.Observed, error) {
	var addrs *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &addrs); err != nil {
		return ifplan.Observed{}, err
	}
	defer windows.FreeMibTable(ptrOf(addrs))
	var routes *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &routes); err != nil {
		return ifplan.Observed{}, err
	}
	defer windows.FreeMibTable(ptrOf(routes))
	out := ifplan.Observed{Addresses: map[netip.Prefix]bool{}, Routes: map[netip.Prefix]bool{}}
	for _, a := range unsafe.Slice(&addrs.Table[0], addrs.NumEntries) { //nolint:gosec // G103: NumEntries rows follow Table in this system allocation.
		if a.InterfaceLuid == o.luid {
			p := netip.PrefixFrom(sockaddrAddr(ptrOf(&a.Address)), int(a.OnLinkPrefixLength))
			out.Addresses[p] = a.DadState == 4 && a.ValidLifetime != 0 && a.PreferredLifetime != 0
		}
	}
	for _, r := range routes.Rows() {
		if r.InterfaceLuid == o.luid && r.Protocol == windows.MIB_IPPROTO_NETMGMT && sockaddrAddr(ptrOf(&r.NextHop)).IsUnspecified() {
			p := netip.PrefixFrom(sockaddrAddr(ptrOf(&r.DestinationPrefix.Prefix)), int(r.DestinationPrefix.PrefixLength))
			out.Routes[p] = true
		}
	}
	return out, nil
}

// putSockaddr writes a as a SOCKADDR_INET at p (28 bytes).
func putSockaddr(p unsafe.Pointer, a netip.Addr) {
	b := (*[28]byte)(p)
	*b = [28]byte{}
	a = a.Unmap()
	if a.Is4() {
		*(*uint16)(p) = windows.AF_INET
		v := a.As4()
		copy(b[4:8], v[:])
		return
	}
	*(*uint16)(p) = windows.AF_INET6
	v := a.As16()
	copy(b[8:24], v[:])
}

func (o winOps) addrRow(a netip.Prefix) *windows.MibUnicastIpAddressRow {
	var row windows.MibUnicastIpAddressRow
	initRow(procInitializeUnicastIPAddressEntry, &row)
	row.InterfaceLuid = o.luid
	putSockaddr(ptrOf(&row.Address), a.Addr())
	row.OnLinkPrefixLength = uint8(a.Bits())
	row.DadState = 4 // IpDadStatePreferred
	return &row
}

func (o winOps) AddAddr(a netip.Prefix) error {
	err := call(procCreateUnicastIPAddressEntry, ptrOf(o.addrRow(a)))
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fs.ErrExist
	}
	return err
}

func (o winOps) DelAddr(a netip.Prefix) error {
	return call(procDeleteUnicastIPAddressEntry, ptrOf(o.addrRow(a)))
}

func (o winOps) routeRow(r netip.Prefix) *windows.MibIpForwardRow2 {
	var row windows.MibIpForwardRow2
	initRow(procInitializeIPForwardEntry, &row)
	row.InterfaceLuid = o.luid
	r = r.Masked()
	putSockaddr(ptrOf(&row.DestinationPrefix.Prefix), r.Addr())
	row.DestinationPrefix.PrefixLength = uint8(r.Bits())
	zero := netip.IPv4Unspecified()
	if r.Addr().Unmap().Is6() {
		zero = netip.IPv6Unspecified()
	}
	putSockaddr(ptrOf(&row.NextHop), zero) // on-link
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	return &row
}

// AddRoute adds r on this adapter only if no other interface routes the
// same prefix (never shadow or replace another route).
func (o winOps) AddRoute(r netip.Prefix) error {
	if idx := o.routedElsewhere(r.Masked()); idx != 0 {
		return errors.New("tunx: already routed via interface " + strconv.Itoa(int(idx)))
	}
	return call(procCreateIPForwardEntry2, ptrOf(o.routeRow(r)))
}

func (o winOps) DelRoute(r netip.Prefix) error {
	return call(procDeleteIPForwardEntry2, ptrOf(o.routeRow(r)))
}

// routedElsewhere is the index of another interface with a route of
// exactly r (0: none).
func (o winOps) routedElsewhere(r netip.Prefix) uint32 {
	fam := uint16(windows.AF_INET)
	if r.Addr().Unmap().Is6() {
		fam = windows.AF_INET6
	}
	var t *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(fam, &t) != nil {
		return 0
	}
	defer windows.FreeMibTable(ptrOf(t))
	for _, row := range t.Rows() {
		if row.InterfaceLuid == o.luid || int(row.DestinationPrefix.PrefixLength) != r.Bits() {
			continue
		}
		if sockaddrAddr(ptrOf(&row.DestinationPrefix.Prefix)) == r.Addr().Unmap() {
			return row.InterfaceIndex
		}
	}
	return 0
}

// sockaddrAddr reads the address of a SOCKADDR_INET.
func sockaddrAddr(p unsafe.Pointer) netip.Addr {
	b := (*[28]byte)(p)
	switch *(*uint16)(p) {
	case windows.AF_INET:
		return netip.AddrFrom4([4]byte(b[4:8]))
	case windows.AF_INET6:
		return netip.AddrFrom16([16]byte(b[8:24]))
	}
	return netip.Addr{}
}

// Forwarding reads the host and the active adapter.
func (x *dev) Forwarding(ipv6 bool) (bool, error) {
	family := forwardingFamily(ipv6)
	if on, err := hostForwards(family); err != nil || !on {
		return false, err
	}
	row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: x.plat.luid}
	err := windows.GetIpInterfaceEntry(&row)
	return row.ForwardingEnabled != 0, err
}

func forwardingFamily(ipv6 bool) uint16 {
	if ipv6 {
		return windows.AF_INET6
	}
	return windows.AF_INET
}

// Forwarding reads the host forwarding setting for the selected family.
func (*Driver) Forwarding(ipv6 bool) (bool, error) { return hostForwards(forwardingFamily(ipv6)) }

func (x *dev) Index() int { return x.plat.index }

func (x *dev) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) { return x.plat.plan.Owned() }
