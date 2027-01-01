//go:build windows && (amd64 || arm64)

package routedrv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/winip"
)

var (
	iphlp = windows.NewLazySystemDLL("iphlpapi.dll")

	luidToGUID  = iphlp.NewProc("ConvertInterfaceLuidToGuid")
	indexToLUID = iphlp.NewProc("ConvertInterfaceIndexToLuid")
)

func winStatus(op string, code uintptr) error {
	if code != 0 {
		return winError(op, windows.Errno(code))
	}
	return nil
}

func winError(op string, err error) error {
	if err == nil {
		return nil
	}
	if code, ok := errors.AsType[windows.Errno](err); ok {
		hint := ""
		if code == windows.ERROR_ACCESS_DENIED || uint32(code) == 0x80070005 {
			hint = " (administrator privileges required)"
		}
		return fmt.Errorf("%s (0x%08x)%s: %w", op, uint32(code), hint, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func interfaceID(name string) (uint64, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	var luid uint64
	code, _, _ := indexToLUID.Call(uintptr(ifi.Index), uintptr(winip.Pointer(&luid)))
	return luid, winStatus(indexToLUID.Name, code)
}

const unicastIF = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF in ws2ipdef.h

func bindSocket(_ tunx.RouteConfig, network string, index int, conn syscall.RawConn) error {
	if index <= 0 || uint64(index) > 0xffffffff {
		return fmt.Errorf("tunx: invalid physical uplink index %d: %w", index, windows.WSAEINVAL)
	}
	v4, err := ipVersion(network)
	if err != nil {
		return err
	}
	// IPv4 takes a network-order DWORD while IPv6 takes a host-order index.
	err = socketOption(conn, func(fd uintptr) error {
		h := windows.Handle(fd)
		if !v4 {
			if e := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, unicastIF, index); e != nil {
				return e
			}
			only, e := windows.GetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
			if e != nil || only != 0 {
				return e
			}
		}
		return windows.SetsockoptInt(h, windows.IPPROTO_IP, unicastIF, int(bits.ReverseBytes32(uint32(index))))
	})
	if err != nil {
		return fmt.Errorf("tunx: bind %s socket to uplink index %d: %w", network, index, err)
	}
	return nil
}

type policyStore struct {
	handle windows.Handle
	key    registry.Key
}

func lockPolicy(base uint32) (policyStore, error) {
	id := strconv.FormatUint(uint64(base), 10)
	name, err := windows.UTF16PtrFromString(`Global\tunx-route-` + id)
	if err != nil {
		return policyStore{}, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return policyStore{}, fmt.Errorf("tunx: policy %d is claimed: %w", base, fs.ErrExist)
		}
		return policyStore{}, winError("CreateMutex", err)
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\tunx\RoutePolicies\`+id, registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		_ = windows.CloseHandle(h)
		return policyStore{}, winError("RegCreateKeyExW", err)
	}
	return policyStore{h, k}, nil
}
func (s policyStore) close() error {
	return errors.Join(winError("RegCloseKey", s.key.Close()), winError("CloseHandle", windows.CloseHandle(s.handle)))
}
func (s policyStore) read() ([]byte, error) {
	b, _, err := s.key.GetBinaryValue("Journal")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	return b, winError("RegQueryValueExW(Journal)", err)
}
func (s policyStore) write(b []byte) error {
	return winError("RegSetValueExW(Journal)", s.key.SetBinaryValue("Journal", b))
}

func ipFamily(v4 bool) uint16 {
	if v4 {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

func readTable(v4 bool, marker uint32) (routeTable, error) {
	var t *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(ipFamily(v4), &t); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(winip.Pointer(t))
	out := make(routeTable)
	// IPv4 adds a local directed-broadcast host route for every on-link
	// route. For an owned route that address is part of the route itself,
	// not a host-delivered address, or each check would split the plan again.
	owned := make(map[nativeRoute]bool)
	for _, r := range t.Rows() {
		dst := netip.PrefixFrom(winip.Addr(r.DestinationPrefix.Prefix), int(r.DestinationPrefix.PrefixLength))
		if v4 && dst.IsValid() && dst.Bits() < 32 && winip.Addr(r.NextHop).IsUnspecified() && r.Protocol == windows.MIB_IPPROTO_NETMGMT && r.Metric == marker-1 {
			owned[nativeRoute{Link: r.InterfaceLuid, Dst: netip.PrefixFrom(lastAddr(dst.Masked()), 32)}] = true
		}
	}
	for _, r := range t.Rows() {
		dst := netip.PrefixFrom(winip.Addr(r.DestinationPrefix.Prefix), int(r.DestinationPrefix.PrefixLength))
		if !dst.IsValid() || dst.Addr().Is4() != v4 {
			return nil, errors.New("tunx: invalid route destination")
		}
		gw := winip.Addr(r.NextHop)
		if !gw.IsValid() {
			return nil, errors.New("tunx: invalid route next hop")
		}
		if gw.IsUnspecified() {
			gw = netip.Addr{}
		}
		out[nativeRoute{Link: r.InterfaceLuid, Dst: dst.Masked(), Gateway: gw}] = observedRoute{
			metric:        r.Metric,
			marked:        r.Protocol == windows.MIB_IPPROTO_NETMGMT && r.Metric == marker-1,
			localDelivery: deliversLocally(&r, dst) && !owned[nativeRoute{Link: r.InterfaceLuid, Dst: dst}],
		}
	}
	return out, nil
}

// deliversLocally reports whether the host stack added r for its own
// addresses. Windows 7 reports these entries as NETMGMT: the host and broadcast
// ones are loopback entries there, and the multicast ranges are well known.
func deliversLocally(r *windows.MibIpForwardRow2, dst netip.Prefix) bool {
	switch {
	case dst.Addr().IsLoopback():
		return true
	case dst.Addr().IsMulticast():
		return r.Protocol == windows.MIB_IPPROTO_LOCAL || r.Origin == windows.NlroWellKnown
	default:
		return dst.Bits() == dst.Addr().BitLen() && (r.Protocol == windows.MIB_IPPROTO_LOCAL || r.Loopback != 0)
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	v := binary.BigEndian.Uint32(b[:]) | (1<<(32-p.Bits()) - 1)
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func changeRoute(row nativeRoute, add bool, marker uint32) error {
	// Every valid table is nonzero. Subtract one to avoid the reserved
	// ULONG_MAX route metric while retaining a distinct ownership marker.
	err := winip.ChangeRoute(row.Link, row.Dst, row.Gateway, marker-1, add)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fs.ErrExist
	}
	return err
}

func metricGUID(link uint64) (string, error) {
	var id windows.GUID
	code, _, _ := luidToGUID.Call(uintptr(winip.Pointer(&link)), uintptr(winip.Pointer(&id)))
	return id.String(), winStatus(luidToGUID.Name, code)
}

func metricRow(link uint64, v4 bool) (windows.MibIpInterfaceRow, error) {
	row := windows.MibIpInterfaceRow{InterfaceLuid: link, Family: ipFamily(v4)}
	err := windows.GetIpInterfaceEntry(&row)
	return row, err
}

func writeMetric(row *windows.MibIpInterfaceRow, auto uint8, metric uint32) error {
	row.UseAutomaticMetric, row.Metric = auto, metric
	return winip.SetInterface(row)
}

func (p *policy) setMetric(link uint64, v4, active bool) error {
	i := slices.IndexFunc(p.log.Metrics, func(m metricBackup) bool { return m.Link == link && m.V4 == v4 })
	if !active {
		if i >= 0 {
			return p.restoreMetric(p.log.Metrics[i])
		}
		return nil
	}
	row, err := metricRow(link, v4)
	if err != nil {
		return err
	}
	id, err := metricGUID(link)
	if err != nil {
		return err
	}
	if i >= 0 && p.log.Metrics[i].GUID != id {
		if err = p.forgetMetric(p.log.Metrics[i]); err != nil {
			return err
		}
		i = -1
	}
	if row.UseAutomaticMetric == 0 && row.Metric == 1 {
		return nil
	}
	if i < 0 {
		p.log.Metrics = append(p.log.Metrics, metricBackup{GUID: id, Link: link, V4: v4, Metric: row.Metric, Automatic: row.UseAutomaticMetric})
		if err = p.save(); err != nil {
			p.log.Metrics = p.log.Metrics[:len(p.log.Metrics)-1]
			return err
		}
	}
	if err = writeMetric(&row, 0, 1); err != nil {
		return err
	}
	row, err = metricRow(link, v4)
	if err == nil && (row.UseAutomaticMetric != 0 || row.Metric != 1) {
		return errors.New("tunx: interface metric missing after application")
	}
	return err
}
func (p *policy) restoreMetric(m metricBackup) error {
	id, err := metricGUID(m.Link)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_FOUND) {
		return p.forgetMetric(m)
	}
	if err != nil {
		return err
	}
	if id != m.GUID {
		return p.forgetMetric(m)
	}
	row, err := metricRow(m.Link, m.V4)
	switch {
	case errors.Is(err, windows.ERROR_NOT_FOUND), errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
	case err != nil:
		return err
	case row.UseAutomaticMetric == 0 && row.Metric == 1:
		if err = writeMetric(&row, m.Automatic, m.Metric); err != nil {
			return err
		}
	}
	return p.forgetMetric(m)
}

func (p *policy) forgetMetric(m metricBackup) error {
	old := p.log.Metrics
	p.log.Metrics = slices.DeleteFunc(slices.Clone(old), func(v metricBackup) bool { return v == m })
	if err := p.save(); err != nil {
		p.log.Metrics = old
		return err
	}
	return nil
}

var routeListeners sync.Map
var routeCallback = windows.NewCallback(func(key, _, _ uintptr) uintptr {
	if ch, ok := routeListeners.Load(key); ok {
		select {
		case ch.(chan struct{}) <- struct{}{}:
		default:
		}
	}
	return 0
})

func watchRoutes(ctx context.Context, r *nativeRouter, report func(tunx.RouteCheck, error)) {
	ch := make(chan struct{}, 1)
	key := new(byte)
	var pin runtime.Pinner
	pin.Pin(key)
	defer pin.Unpin()
	id := uintptr(winip.Pointer(key))
	routeListeners.Store(id, ch)
	defer routeListeners.Delete(id)
	var h windows.Handle
	if err := windows.NotifyRouteChange2(windows.AF_UNSPEC, routeCallback, winip.Pointer(key), true, &h); err != nil {
		report(tunx.RouteCheck{}, err)
		return
	}
	defer func() {
		if err := windows.CancelMibChangeNotify2(h); err != nil {
			report(tunx.RouteCheck{}, fmt.Errorf("cancel route notifications: %w", err))
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.done:
			return
		case <-ch:
			c, err := r.Routes()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			report(c, err)
		}
	}
}

func pathMetric(row nativeRoute, obs observedRoute) (uint64, error) {
	link, err := metricRow(row.Link, row.Dst.Addr().Is4())
	return uint64(obs.metric) + uint64(link.Metric), err
}

func transportIndex(link uint64) (int, error) {
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceLuidToIndex")
	var index uint32
	code, _, _ := proc.Call(uintptr(winip.Pointer(&link)), uintptr(winip.Pointer(&index)))
	return int(index), winStatus(proc.Name, code)
}

func privileged() (tunx.Lack, string) {
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &t); err != nil {
		return tunx.LackDenied, "not elevated: run with administrator privileges"
	}
	defer func() { _ = t.Close() }()
	if !t.IsElevated() {
		return tunx.LackDenied, "not elevated: run with administrator privileges"
	}
	return tunx.LackNone, ""
}

// hangUp has nothing to end: the filters are about connections of the host to
// others, and replies pass.
func hangUp([]tunx.Listener) error { return nil }
