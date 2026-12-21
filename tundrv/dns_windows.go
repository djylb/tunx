//go:build windows

package tundrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx/internal/winip"
)

var (
	dnsGUID         = iphlpapi.NewProc("ConvertInterfaceLuidToGuid")
	setInterfaceDNS = iphlpapi.NewProc("SetInterfaceDnsSettings")
)

// DNS_INTERFACE_SETTINGS_VERSION1 in netioapi.h. The flags start at
// offset eight even on 32-bit Windows.
type dnsSettings struct {
	version          uint32
	_                uint32
	flags            uint64
	_, nameServer, _ *uint16
	_                [4]uint32
	_                *uint16
}

// The GUID is a by-value parameter. Win64 x86 passes a pointer to the
// copy, ARM64 uses two registers and Win32 uses four stack slots.
func writeDNS(id windows.GUID, settings *dnsSettings) error {
	var code uintptr
	switch runtime.GOARCH {
	case "arm64":
		words := (*[2]uint64)(winip.Pointer(&id))
		code, _, _ = setInterfaceDNS.Call(uintptr(words[0]), uintptr(words[1]), uintptr(winip.Pointer(settings)))
	case "386":
		words := (*[4]uint32)(winip.Pointer(&id))
		code, _, _ = setInterfaceDNS.Call(uintptr(words[0]), uintptr(words[1]), uintptr(words[2]), uintptr(words[3]), uintptr(winip.Pointer(settings)))
	default:
		code, _, _ = setInterfaceDNS.Call(uintptr(winip.Pointer(&id)), uintptr(winip.Pointer(settings)))
	}
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

func (p *platform) DNS() ([]netip.Addr, error) {
	if err := setInterfaceDNS.Find(); err != nil {
		return nil, errors.Join(errors.ErrUnsupported, err)
	}
	size := uint32(15000)
	for {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(winip.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && size > uint32(len(buf)) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for row := first; row != nil; row = row.Next {
			if row.Luid != p.luid {
				continue
			}
			var v4, v6 []netip.Addr
			for server := row.FirstDnsServerAddress; server != nil; server = server.Next {
				a, ok := netip.AddrFromSlice(server.Address.IP())
				if !ok {
					return nil, errors.New("invalid adapter DNS address")
				}
				if a.Unmap().Is4() {
					v4 = append(v4, a.Unmap())
				} else {
					v6 = append(v6, a)
				}
			}
			return append(v4, v6...), nil
		}
		return nil, net.ErrClosed
	}
}

func familyDNS(servers []netip.Addr, v6 bool) []string {
	var out []string
	for _, a := range servers {
		if a.Is6() == v6 {
			out = append(out, a.String())
		}
	}
	return out
}

func (p *platform) SetDNS(servers []netip.Addr) error {
	current, err := p.DNS()
	if err != nil {
		return err
	}
	var id windows.GUID
	code, _, _ := dnsGUID.Call(uintptr(winip.Pointer(&p.luid)), uintptr(winip.Pointer(&id)))
	if code != 0 {
		return windows.Errno(code)
	}
	for _, v6 := range []bool{false, true} {
		ips := familyDNS(servers, v6)
		if slices.Equal(ips, familyDNS(current, v6)) {
			continue
		}
		names, err := windows.UTF16PtrFromString(strings.Join(ips, ","))
		if err != nil {
			return err
		}
		settings := dnsSettings{version: 1, flags: 2, nameServer: names} // DNS_SETTING_NAMESERVER
		if v6 {
			settings.flags |= 1 // DNS_SETTING_IPV6
		}
		if err := writeDNS(id, &settings); err != nil {
			return fmt.Errorf("DNS servers %v (IPv6=%t): %w", ips, v6, err)
		}
	}
	return nil
}
