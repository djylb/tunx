//go:build windows && (amd64 || arm64)

package routedrv

import (
	"context"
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

	indexToLUID = iphlp.NewProc("ConvertInterfaceIndexToLuid")
)

func winStatus(code uintptr) error {
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

func interfaceID(name string) (uint64, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	var luid uint64
	code, _, _ := indexToLUID.Call(uintptr(ifi.Index), uintptr(winip.Pointer(&luid)))
	return luid, winStatus(code)
}

func bindSocket(_ tunx.RouteConfig, network string, index int, conn syscall.RawConn) error {
	if index <= 0 || uint64(index) > 0xffffffff {
		return windows.WSAEINVAL
	}
	v4, err := ipVersion(network)
	if err != nil {
		return err
	}
	// Both UNICAST_IF options are 31 in ws2ipdef.h. IPv4 takes a
	// network-order DWORD while IPv6 takes a host-order index.
	level := windows.IPPROTO_IPV6
	if v4 {
		level = windows.IPPROTO_IP
		index = int(bits.ReverseBytes32(uint32(index)))
	}
	return socketOption(conn, func(fd uintptr) error { return windows.SetsockoptInt(windows.Handle(fd), level, 31, index) })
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
		return policyStore{}, err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\tunx\RoutePolicies\`+id, registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		_ = windows.CloseHandle(h)
		return policyStore{}, err
	}
	return policyStore{h, k}, nil
}
func (s policyStore) close() { _ = s.key.Close(); _ = windows.CloseHandle(s.handle) }
func (s policyStore) read() ([]byte, error) {
	b, _, err := s.key.GetBinaryValue("Journal")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	return b, err
}
func (s policyStore) write(b []byte) error { return s.key.SetBinaryValue("Journal", b) }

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
	for _, r := range t.Rows() {
		dst := netip.PrefixFrom(winip.Addr(r.DestinationPrefix.Prefix), int(r.DestinationPrefix.PrefixLength))
		if !dst.IsValid() {
			continue
		}
		gw := winip.Addr(r.NextHop)
		if gw.IsUnspecified() {
			gw = netip.Addr{}
		}
		out[nativeRoute{Link: r.InterfaceLuid, Dst: dst.Masked(), Gateway: gw}] = observedRoute{
			marked:        r.Protocol == windows.MIB_IPPROTO_NETMGMT && r.Metric == marker-1,
			localDelivery: r.Protocol == windows.MIB_IPPROTO_LOCAL && (dst.Bits() == dst.Addr().BitLen() || dst.Addr().IsLoopback() || dst.Addr().IsMulticast()),
		}
	}
	return out, nil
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
	if row.UseAutomaticMetric == 0 && row.Metric == 1 {
		return nil
	}
	if i < 0 {
		p.log.Metrics = append(p.log.Metrics, metricBackup{link, v4, row.Metric, row.UseAutomaticMetric})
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
	old := p.log.Metrics
	p.log.Metrics = slices.DeleteFunc(slices.Clone(old), func(v metricBackup) bool { return v == m })
	if err = p.save(); err != nil {
		p.log.Metrics = old
		return err
	}
	return nil
}

// BFE removes all dynamic objects when the owning RPC session ends.
func flushAnchor(*policy) (int, error) { return 0, nil }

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

func scopeDefaults(*policy, bool, routeTable, map[nativeRoute]bool) {}
