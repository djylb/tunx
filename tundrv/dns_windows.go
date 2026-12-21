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
	"golang.org/x/sys/windows/registry"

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

func (p *platform) dnsInterface() (windows.GUID, error) {
	var id windows.GUID
	if err := setInterfaceDNS.Find(); err != nil {
		return id, errors.Join(errors.ErrUnsupported, err)
	}
	code, _, _ := dnsGUID.Call(uintptr(winip.Pointer(&p.luid)), uintptr(winip.Pointer(&id)))
	if code != 0 {
		return id, windows.Errno(code)
	}
	return id, nil
}

func (p *platform) effectiveDNS() ([]netip.Addr, error) {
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

func dnsRegistryPath(service string, id windows.GUID) string {
	return `SYSTEM\CurrentControlSet\Services\` + service + `\Parameters\Interfaces\` + id.String()
}

var errExternalWindowsDNS = errors.New("servers managed outside tunx")

// Read the static settings which SetInterfaceDnsSettings writes. Profile
// and DHCP options belong to other owners, even if their values are
// identical to the resolver's built-in defaults or currently shadowed.
func configuredDNS(id windows.GUID) ([]netip.Addr, error) {
	if err := checkWindowsDNSPolicy(); err != nil {
		return nil, err
	}
	var out []netip.Addr
	for i, service := range []string{"Tcpip", "Tcpip6"} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsRegistryPath(service, id), registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		servers, err := readDNSRegistry(key, i == 1)
		if err = errors.Join(err, key.Close()); err != nil {
			return nil, err
		}
		out = append(out, servers...)
	}
	return out, nil
}

func checkWindowsDNSPolicy() error {
	// The DNSClient NameServer policy applies to every connection.
	const path = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	present, err := hasDNSOption(key, "NameServer")
	if present {
		err = errExternalWindowsDNS
	}
	return errors.Join(err, key.Close())
}

func hasDNSOption(key registry.Key, name string) (bool, error) {
	n, typ, err := key.GetValue(name, nil)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		raw, _, err := key.GetStringValue(name)
		return strings.TrimSpace(raw) != "", err
	case registry.MULTI_SZ:
		values, _, err := key.GetStringsValue(name)
		return slices.ContainsFunc(values, func(s string) bool { return strings.TrimSpace(s) != "" }), err
	default:
		return n != 0, nil
	}
}

func readDNSRegistry(key registry.Key, v6 bool) ([]netip.Addr, error) {
	for _, name := range []string{"ProfileNameServer", "DhcpNameServer", "Dhcpv6DNSServers"} {
		present, err := hasDNSOption(key, name)
		if err != nil {
			return nil, err
		}
		if present {
			return nil, errExternalWindowsDNS
		}
	}
	raw, _, err := key.GetStringValue("NameServer")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for field := range strings.FieldsSeq(strings.ReplaceAll(raw, ",", " ")) {
		a, err := netip.ParseAddr(field)
		if err != nil || a.Unmap().Is6() != v6 {
			return nil, errExternalWindowsDNS
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// Windows lists these built-in IPv6 resolvers even without interface DNS
// configuration. Recognize them only in the effective list.
func systemDNSFallback(a netip.Addr) bool {
	if !a.Is6() {
		return false
	}
	b := a.As16()
	return b[15] >= 1 && b[15] <= 3 &&
		b == [16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, b[15]}
}

func (p *platform) DNS() ([]netip.Addr, error) {
	id, err := p.dnsInterface()
	if err != nil {
		return nil, err
	}
	configured, err := configuredDNS(id)
	if err != nil {
		return nil, err
	}
	effective, err := p.effectiveDNS()
	if err != nil {
		return nil, err
	}
	return trackedWindowsDNS(configured, effective)
}

func trackedWindowsDNS(configured, effective []netip.Addr) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, v6 := range []bool{false, true} {
		static := familyDNS(configured, v6)
		active := familyDNS(effective, v6)
		active = slices.DeleteFunc(active, func(a netip.Addr) bool {
			return systemDNSFallback(a) && !slices.Contains(static, a)
		})
		if len(static) == 0 {
			out = append(out, active...)
			continue
		}
		if len(active) != 0 && !slices.Equal(active, static) {
			return nil, errExternalWindowsDNS
		}
		out = append(out, static...)
	}
	return out, nil
}

func familyDNS(servers []netip.Addr, v6 bool) []netip.Addr {
	var out []netip.Addr
	for _, a := range servers {
		if a.Is6() == v6 {
			out = append(out, a)
		}
	}
	return out
}

func (p *platform) SetDNS(servers []netip.Addr) error {
	id, err := p.dnsInterface()
	if err != nil {
		return err
	}
	current, err := configuredDNS(id)
	if err != nil {
		return err
	}
	for _, v6 := range []bool{false, true} {
		ips := familyDNS(servers, v6)
		if slices.Equal(ips, familyDNS(current, v6)) {
			continue
		}
		var values []string
		for _, a := range ips {
			values = append(values, a.String())
		}
		names, err := windows.UTF16PtrFromString(strings.Join(values, ","))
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
