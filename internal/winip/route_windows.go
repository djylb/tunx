// Package winip provides the IP Helper calls shared by Windows device and policy routes.
package winip

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dll          = windows.NewLazySystemDLL("iphlpapi.dll")
	initRoute    = dll.NewProc("InitializeIpForwardEntry")
	addRoute     = dll.NewProc("CreateIpForwardEntry2")
	delRoute     = dll.NewProc("DeleteIpForwardEntry2")
	setInterface = dll.NewProc("SetIpInterfaceEntry")
)

// Pointer converts a live native argument at the call site. Pointer-to-uintptr
// conversions belong inside the syscall argument list.
func Pointer[T any](p *T) unsafe.Pointer {
	return unsafe.Pointer(p) //nolint:gosec // G103: Win32 procedures require a pointer to their native argument.
}

// SetInterface writes an IP interface row read from GetIpInterfaceEntry.
func SetInterface(row *windows.MibIpInterfaceRow) error {
	if row.Family == windows.AF_INET {
		row.SitePrefixLength = 0
	}
	code, _, _ := setInterface.Call(uintptr(Pointer(row)))
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

// Addr reads an IP address from a SOCKADDR_INET.
func Addr(a windows.RawSockaddrInet) netip.Addr {
	switch a.Family {
	case windows.AF_INET:
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], a.Data[0])
		return netip.AddrFrom4(b)
	case windows.AF_INET6:
		var b [16]byte
		for i := range 4 {
			binary.NativeEndian.PutUint32(b[i*4:], a.Data[i+1])
		}
		return netip.AddrFrom16(b)
	}
	return netip.Addr{}
}

func sockaddr(a netip.Addr) windows.RawSockaddrInet {
	out := windows.RawSockaddrInet{Family: windows.AF_INET6}
	if a.Is4() {
		out.Family = windows.AF_INET
		b := a.As4()
		out.Data[0] = binary.NativeEndian.Uint32(b[:])
		return out
	}
	b := a.As16()
	for i := range 4 {
		out.Data[i+1] = binary.NativeEndian.Uint32(b[i*4:])
	}
	return out
}

// ChangeRoute creates exclusively or removes the specified IP Helper route.
func ChangeRoute(link uint64, dst netip.Prefix, gateway netip.Addr, metric uint32, add bool) error {
	var r windows.MibIpForwardRow2
	_, _, lastErr := initRoute.Call(uintptr(Pointer(&r)))
	_ = lastErr // InitializeIpForwardEntry returns void.
	r.InterfaceLuid = link
	r.DestinationPrefix.Prefix = sockaddr(dst.Addr())
	r.DestinationPrefix.PrefixLength = uint8(dst.Bits())
	r.NextHop.Family = r.DestinationPrefix.Prefix.Family
	if gateway.IsValid() {
		r.NextHop = sockaddr(gateway)
	}
	r.Metric, r.Protocol = metric, windows.MIB_IPPROTO_NETMGMT
	proc := delRoute
	if add {
		proc = addRoute
	}
	code, _, _ := proc.Call(uintptr(Pointer(&r)))

	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}
