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
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
	"github.com/djylb/tunx/internal/routepolicy"
	"github.com/djylb/tunx/internal/winip"
)

// detect: Wintun needs an elevated process and a loadable wintun.dll; a
// family forwards when it is on for at least one interface of the host
// (never turned on here; fwdHints say how).
func detect() tunx.Caps {
	v := windows.RtlGetVersion()
	c := tunx.Caps{SingleTUN: singleAdapter(v.MajorVersion, v.MinorVersion)}
	if !elevated() {
		c.WhyTUN = append(c.WhyTUN, "not elevated: run with administrator privileges")
		c.TUNLack = tunx.LackDenied
		return c
	}
	if err := loadWintun(); err != nil {
		c.WhyTUN = append(c.WhyTUN, err.Error())
		c.TUNLack = tunx.LackNoDevice
		return c
	}
	c.TUN = true
	h4, h6 := fwdHints(v.MajorVersion, v.MinorVersion)
	if on, _ := hostForwards(windows.AF_INET); !on {
		c.NoFwd4 = "IPv4 forwarding is off on every interface: " + h4 + " and route the pool to this host"
		c.Fwd4Lack = tunx.LackDisabled
	}
	if on, _ := hostForwards(windows.AF_INET6); !on {
		c.NoFwd6 = "IPv6 forwarding is off on every interface: " + h6 + " and route the pool to this host"
		c.Fwd6Lack = tunx.LackDisabled
	}
	return c
}

// elevated reports whether the process token is elevated. The token is
// opened and closed: the GetCurrentProcessToken pseudo-handle needs
// Windows 8.
func elevated() bool {
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &t); err != nil {
		return false
	}
	defer func() { _ = t.Close() }()
	return t.IsElevated()
}

// fwdHints are how to turn forwarding on for IPv4 and IPv6 on Windows
// major.minor: Set-NetIPInterface needs Windows 8 (6.2); before it,
// IPEnableRouter (IPv4) and netsh (IPv6).
func fwdHints(major, minor uint32) (v4, v6 string) {
	if major > 6 || major == 6 && minor >= 2 {
		return "enable it on the LAN interface (Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled, or IPEnableRouter)",
			"enable it on the LAN interface (Set-NetIPInterface -AddressFamily IPv6 -Forwarding Enabled)"
	}
	return `set IPEnableRouter=1 (DWORD) under HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters and restart Windows, or run netsh interface ipv4 set interface "<LAN>" forwarding=enabled`,
		`run netsh interface ipv6 set interface "<LAN>" forwarding=enabled`
}

// singleAdapter: before Windows 8 (6.2) the system installs the driver again
// for each new Wintun adapter, which stops all that exist.
func singleAdapter(major, minor uint32) bool { return major < 6 || major == 6 && minor < 2 }

// Interface types not counted as the host forwarding (netioapi/ipifcons.h).
const (
	ifTypeLoopback = 24
	ifTypeVirtual  = 53 // Wintun and other software tunnels, ours included
)

// initRow runs an Initialize*Entry procedure of iphlpapi on row: they
// return nothing, so neither the result nor the error means anything.
func initRow[T any](p *windows.LazyProc, row *T) {
	_, _, e := p.Call(uintptr(winip.Pointer(row)))
	_ = e
}

// ifaceRows reads the interfaces that have family one by one: the rows of
// GetIpInterfaceTable are shorter before Windows 8.
func ifaceRows(family uint16) ([]windows.MibIpInterfaceRow, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	rows := make([]windows.MibIpInterfaceRow, 0, len(interfaces))
	for _, i := range interfaces {
		row := windows.MibIpInterfaceRow{Family: family, InterfaceIndex: uint32(i.Index)} //nolint:gosec // G115: the system's index
		switch err := windows.GetIpInterfaceEntry(&row); {
		case err == nil:
			rows = append(rows, row)
		case !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND): // else it lacks the family, or went
			return nil, err
		}
	}
	return rows, nil
}

// hostForwards reports whether some interface of family other than
// loopback and software tunnels forwards.
func hostForwards(family uint16) (bool, error) {
	rows, err := ifaceRows(family)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rows, func(r windows.MibIpInterfaceRow) bool {
		typ := r.InterfaceLuid >> 48
		return typ != ifTypeLoopback && typ != ifTypeVirtual && r.ForwardingEnabled != 0
	}), nil
}

// create opens a Wintun adapter named c.Name (its %d numbered past the
// existing interfaces) with a GUID derived from that name.
func (dr *Driver) create(c tunx.TunConfig) (tun.Device, error) {
	if err := loadWintun(); err != nil {
		return nil, err
	}
	name := c.Name
	if strings.Contains(name, "%d") {
		interfaces, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		name = numbered(name, func(n string) bool {
			return slices.ContainsFunc(interfaces, func(i net.Interface) bool { return i.Name == n })
		})
	}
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
	// The wintun package loads the module with the LOAD_LIBRARY_SEARCH_*
	// flags, which Windows 7 has only with KB2533623 (it brings
	// AddDllDirectory); without it every load fails with
	// ERROR_INVALID_PARAMETER, whatever is preloaded here.
	if procAddDllDirectory.Find() != nil {
		return errNoSearchFlags
	}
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

// procAddDllDirectory exists exactly where LoadLibraryEx takes the
// LOAD_LIBRARY_SEARCH_* flags (Windows 8, or 7 with KB2533623).
var procAddDllDirectory = windows.NewLazySystemDLL("kernel32.dll").NewProc("AddDllDirectory")

// errNoSearchFlags: Windows 7 without KB2533623.
var errNoSearchFlags = errors.New("tunx: Wintun needs the Windows 7 update KB2533623 (LoadLibraryEx search flags, AddDllDirectory): install it, then restart")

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
	index  int
	luid   uint64
	plan   ifplan.State
	policy routepolicy.Device
}

// IP Helper calls x/sys does not wrap (netioapi.h).
var (
	iphlpapi                            = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeUnicastIPAddressEntry = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIPAddressEntry     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIPAddressEntry     = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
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
	err := p.ipInterfaces(func(row *windows.MibIpInterfaceRow) error {
		p.index = int(row.InterfaceIndex)
		row.DadTransmits, row.RouterDiscoveryBehavior = 0, 0 // RouterDiscoveryDisabled
		row.ForwardingEnabled = 0
		if c.Forward {
			on, err := hostForwards(row.Family)
			if err != nil {
				return err
			}
			if on {
				row.ForwardingEnabled = 1
			}
		}
		return writeMTU(row, c.MTU)
	})
	if err == nil {
		p.policy.Open(p.luid)
	}
	return err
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
	return winip.SetInterface(row)
}

func (p *platform) setMTU(mtu int) error {
	return setFamilyMTU(p.ipInterfaces, writeMTU, mtu)
}

func (x *dev) MTU() int {
	return familyMTU(x.plat.ipInterfaces, func(row *windows.MibIpInterfaceRow) uint32 { return row.NlMtu })
}

// close: Windows removes the adapter's addresses and routes with it.
func (p *platform) close() error {
	p.policy.Close()
	return p.plan.Close(p)
}

func (x *dev) Switch(version uint64, plans ...tunx.Plan) (tunx.Applied, error) {
	plans = slices.Clone(plans)
	for i, p := range plans {
		// Windows stores the two ordered lists independently.
		plans[i].DNS = slices.Clone(p.DNS)
		slices.SortStableFunc(plans[i].DNS, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
		if err := ifplan.CheckNoPreferredSource(p.Routes); err != nil {
			return tunx.Applied{}, err
		}
	}
	return x.plat.plan.Switch(x.plat.ops(), &x.plat, version, plans...)
}

// Configure sets exactly addrs and routes on this adapter (and only on
// it).
func (x *dev) Configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	if err := ifplan.CheckNoPreferredSource(routes); err != nil {
		return tunx.Applied{}, err
	}
	return x.plat.plan.Set(x.plat.ops(), version, addrs, routes)
}

// winOps are the ifplan operations on one adapter (by LUID).
type winOps struct {
	luid        uint64
	readRoutes  func(uint16, **windows.MibIpForwardTable2) error
	changeRoute func(uint64, netip.Prefix, netip.Addr, uint32, bool) error
}

func (p *platform) ops() winOps {
	return winOps{luid: p.luid, readRoutes: windows.GetIpForwardTable2, changeRoute: winip.ChangeRoute}
}

func (o winOps) Inspect() (ifplan.Observed, error) {
	var addrs *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &addrs); err != nil {
		return ifplan.Observed{}, err
	}
	defer windows.FreeMibTable(winip.Pointer(addrs))
	var routes *windows.MibIpForwardTable2
	if err := o.readRoutes(windows.AF_UNSPEC, &routes); err != nil {
		return ifplan.Observed{}, err
	}
	defer windows.FreeMibTable(winip.Pointer(routes))
	out := ifplan.Observed{Addresses: map[netip.Prefix]bool{}, Routes: map[tunx.Route]bool{}}
	for _, a := range unsafe.Slice(&addrs.Table[0], addrs.NumEntries) { //nolint:gosec // G103: NumEntries rows follow Table in this system allocation.
		if a.InterfaceLuid == o.luid {
			p := netip.PrefixFrom(sockaddrAddr(winip.Pointer(&a.Address)), int(a.OnLinkPrefixLength))
			out.Addresses[p] = a.DadState == 4 && a.ValidLifetime != 0 && a.PreferredLifetime != 0
		}
	}
	for _, r := range routes.Rows() {
		if r.InterfaceLuid == o.luid && r.Protocol == windows.MIB_IPPROTO_NETMGMT && sockaddrAddr(winip.Pointer(&r.NextHop)).IsUnspecified() {
			p := netip.PrefixFrom(sockaddrAddr(winip.Pointer(&r.DestinationPrefix.Prefix)), int(r.DestinationPrefix.PrefixLength))
			out.Routes[tunx.Route{Dst: p}] = true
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
	putSockaddr(winip.Pointer(&row.Address), a.Addr())
	row.OnLinkPrefixLength = uint8(a.Bits())
	row.DadState = 4 // IpDadStatePreferred
	return &row
}

func (o winOps) AddAddr(a netip.Prefix) error {
	err := call(procCreateUnicastIPAddressEntry, winip.Pointer(o.addrRow(a)))
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fs.ErrExist
	}
	return err
}

func (o winOps) DelAddr(a netip.Prefix) error {
	return call(procDeleteUnicastIPAddressEntry, winip.Pointer(o.addrRow(a)))
}

// AddRoute adds r on this adapter only if no other interface routes the
// same prefix (never shadow or replace another route). Multicast is routed on
// each interface by itself.
func (o winOps) AddRoute(route tunx.Route) error {
	r := route.Dst.Masked()
	if !r.Addr().IsMulticast() {
		idx, err := o.routedElsewhere(r)
		if err != nil {
			return err
		}
		if idx != 0 {
			return errors.New("tunx: already routed via interface " + strconv.Itoa(int(idx)))
		}
	}
	return o.changeRoute(o.luid, r, netip.Addr{}, 0, true)
}

func (o winOps) DelRoute(route tunx.Route) error {
	return o.changeRoute(o.luid, route.Dst.Masked(), netip.Addr{}, 0, false)
}

// routedElsewhere is the index of another interface with a route of
// exactly r (0: none).
func (o winOps) routedElsewhere(r netip.Prefix) (uint32, error) {
	fam := uint16(windows.AF_INET)
	if r.Addr().Unmap().Is6() {
		fam = windows.AF_INET6
	}
	var t *windows.MibIpForwardTable2
	if err := o.readRoutes(fam, &t); err != nil {
		return 0, err
	}
	defer windows.FreeMibTable(winip.Pointer(t))
	for _, row := range t.Rows() {
		if row.InterfaceLuid == o.luid || int(row.DestinationPrefix.PrefixLength) != r.Bits() {
			continue
		}
		if sockaddrAddr(winip.Pointer(&row.DestinationPrefix.Prefix)) == r.Addr().Unmap() {
			return row.InterfaceIndex, nil
		}
	}
	return 0, nil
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

func (x *dev) OwnedRoutes() ([]netip.Prefix, []netip.Prefix) {
	addrs, routes := x.plat.plan.Owned()
	return addrs, x.plat.policy.Merge(routes)
}
