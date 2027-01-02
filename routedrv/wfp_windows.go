//go:build windows && (amd64 || arm64)

package routedrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx/internal/winip"
)

var (
	wfp            = windows.NewLazySystemDLL("fwpuclnt.dll")
	engineOpen     = wfp.NewProc("FwpmEngineOpen0")
	appIDFromFile  = wfp.NewProc("FwpmGetAppIdFromFileName0")
	freeWFP        = wfp.NewProc("FwpmFreeMemory0")
	engineClose    = wfp.NewProc("FwpmEngineClose0")
	txnBegin       = wfp.NewProc("FwpmTransactionBegin0")
	txnCommit      = wfp.NewProc("FwpmTransactionCommit0")
	txnAbort       = wfp.NewProc("FwpmTransactionAbort0")
	providerAdd    = wfp.NewProc("FwpmProviderAdd0")
	providerDelete = wfp.NewProc("FwpmProviderDeleteByKey0")
	sublayerDelete = wfp.NewProc("FwpmSubLayerDeleteByKey0")
	enumCreate     = wfp.NewProc("FwpmFilterCreateEnumHandle0")
	enumFilters    = wfp.NewProc("FwpmFilterEnum0")
	enumDestroy    = wfp.NewProc("FwpmFilterDestroyEnumHandle0")
	getFilter      = wfp.NewProc("FwpmFilterGetById0")
	sublayerAdd    = wfp.NewProc("FwpmSubLayerAdd0")
	filterAdd      = wfp.NewProc("FwpmFilterAdd0")
	filterDelete   = wfp.NewProc("FwpmFilterDeleteById0")
)

// SDK identifiers from fwpmu.h.
func guid(s string) windows.GUID {
	g, err := windows.GUIDFromString("{" + s + "}")
	if err != nil {
		panic(err)
	}
	return g
}

var (
	appID          = guid("d78e1e87-8644-4ea5-9437-d809ecefc971")
	connect4       = guid("c38d57d1-05a7-4c33-904f-7fbceee60e82")
	connect6       = guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
	connectLayers  = [...]windows.GUID{connect4, connect6}
	localInterface = guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4")
	remoteAddress  = guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
	remotePort     = guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")
	ipProtocol     = guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
	conditionFlags = guid("632ce23b-5167-435c-86d7-e903684aa80c")
)

// Native layouts from fwpmtypes.h and fwptypes.h (64-bit WFP ABI).
type displayData struct {
	name *uint16
	_    *uint16 // description
}
type byteBlob struct {
	size uint32
	data *byte
}

// sublayer mirrors a WFP C struct; its field order must match fwpmtypes.h, so it is not reordered for alignment.
type sublayer struct {
	key      windows.GUID
	display  displayData
	flags    uint16
	provider *windows.GUID
	_        byteBlob // provider data
	weight   uint16
}
type wfpValue struct {
	typ   uint32
	value uintptr
}
type condition struct {
	key   windows.GUID
	match uint32
	value wfpValue
}

// wfpFilter mirrors a WFP C struct; its field order must match fwpmtypes.h, so it is not reordered for alignment.
type wfpFilter struct {
	_          windows.GUID // filter key
	display    displayData
	flags      uint32
	provider   *windows.GUID
	_          byteBlob // provider data
	layer, sub windows.GUID
	weight     wfpValue
	count      uint32
	conditions *condition
	action     uint32
	_          windows.GUID // action key
	_          uint32       // context union alignment
	context    windows.GUID
	_          *windows.GUID // reserved
	id         uint64
	_          wfpValue // effective weight
}

const (
	filterPersistent = 0x1
	filterDisabled   = 0x20
	fwpUint8         = 1
	fwpUint16        = 2
	fwpUint32        = 3
	fwpUint64        = 4
	fwpByteArray16   = 11
	fwpBlock         = 0x1001
	fwpPermit        = 0x1002
)

type provider struct {
	key     windows.GUID
	display displayData
	flags   uint32
	data    byteBlob
	service *uint16
}

type firewallJournal struct {
	Provider string `json:"provider"`
	Sublayer string `json:"sublayer"`
	// Block is set from before persistent filters are in force.
	Block bool `json:"block,omitempty"`
}

// remains reports whether the system keeps rules that block for this journal.
func (j firewallJournal) remains() bool { return j.Block }

func (j firewallJournal) of(keys wfpKeys) bool {
	j.Block = false
	return j == keys.journal()
}

type wfpKeys struct {
	Provider windows.GUID
	Sublayer windows.GUID
}

func firewallKeys(base uint32) wfpKeys {
	providerKey := guid("00000000-fac3-48fe-910d-cd2ea20ab017")
	subKey := guid("00000000-f8a7-482a-a70f-d8c5d1719f88")
	providerKey.Data1, subKey.Data1 = base, base
	return wfpKeys{providerKey, subKey}
}

func (keys wfpKeys) journal() firewallJournal {
	return firewallJournal{Provider: keys.Provider.String(), Sublayer: keys.Sublayer.String()}
}

type firewall struct{ ids []uint64 }

// The router of this system does not steer packets of other interfaces.
func (*firewall) steers() bool         { return false }
func (*firewall) repair(*policy) error { return nil }
func (*firewall) fault() error         { return nil }

func (*firewall) adopt(*policy) {} // a change is a transaction

// Filters go with the sweep.
func (*policy) failOpen() error { return nil }

func (*firewall) unlink(*policy, uint64) error { return nil }

func withEngine(fn func(uintptr) error) (err error) {
	var h windows.Handle
	code, _, _ := engineOpen.Call(0, 10, 0, 0, uintptr(winip.Pointer(&h)))
	if err = winStatus(engineOpen.Name, code); err != nil {
		return err
	}
	defer func() {
		code, _, _ = engineClose.Call(uintptr(h))
		err = errors.Join(err, winStatus(engineClose.Name, code))
	}()
	return fn(uintptr(h))
}

func transaction(h uintptr, fn func() error) (err error) {
	code, _, _ := txnBegin.Call(h, 0)
	if err = winStatus(txnBegin.Name, code); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			code, _, _ = txnAbort.Call(h)
			err = errors.Join(err, winStatus(txnAbort.Name, code))
		}
	}()
	if err = fn(); err != nil {
		return err
	}
	code, _, _ = txnCommit.Call(h)
	committed = code == 0
	return winStatus(txnCommit.Name, code)
}

func (rule *wfpFilter) activeFor(block bool) bool {
	return rule.flags&filterDisabled == 0 && (rule.flags&filterPersistent != 0) == block
}

func (f *firewall) intact(p *policy) (bool, error) {
	keys := firewallKeys(p.cfg.PriorityBase)
	ok := len(f.ids) > 0
	err := withEngine(func(h uintptr) error {
		for _, id := range f.ids {
			var rule *wfpFilter
			code, _, _ := getFilter.Call(h, uintptr(id), uintptr(winip.Pointer(&rule)))
			if code == uintptr(windows.FWP_E_FILTER_NOT_FOUND) {
				ok = false
				break
			}
			if err := winStatus(getFilter.Name, code); err != nil {
				return err
			}
			ok = rule.provider != nil && *rule.provider == keys.Provider && rule.sub == keys.Sublayer && rule.activeFor(p.guard.block || p.live.Pending)
			_, _, _ = freeWFP.Call(uintptr(winip.Pointer(&rule)))
			if !ok {
				break
			}
		}
		return nil
	})
	return ok, err
}

// enumTemplate mirrors a WFP C struct; its field order must match fwpmtypes.h, so it is not reordered for alignment.
type enumTemplate struct {
	provider *windows.GUID
	layer    windows.GUID
	_, flags uint32
	_        uintptr
	_        uint32
	_        uintptr
	mask     uint32
	_        uintptr
}

func removeFilters(h uintptr, keys wfpKeys, layers []windows.GUID) (int, error) {
	var count int
	for _, layer := range layers {
		n, err := removeLayerFilters(h, keys, layer)
		count += n
		if err != nil {
			return count, err
		}
	}
	return count, nil
}

func removeLayerFilters(h uintptr, keys wfpKeys, layer windows.GUID) (count int, err error) {
	template := enumTemplate{provider: &keys.Provider, layer: layer, flags: 16, mask: 0xffffffff} // INCLUDE_DISABLED
	var e windows.Handle
	code, _, _ := enumCreate.Call(h, uintptr(winip.Pointer(&template)), uintptr(winip.Pointer(&e)))
	if code == uintptr(windows.FWP_E_PROVIDER_NOT_FOUND) {
		return 0, nil
	}
	if err = winStatus(enumCreate.Name, code); err != nil {
		return 0, err
	}
	defer func() {
		result, _, _ := enumDestroy.Call(h, uintptr(e))
		err = errors.Join(err, winStatus(enumDestroy.Name, result))
	}()
	for {
		var page **wfpFilter
		var n uint32
		code, _, _ = enumFilters.Call(h, uintptr(e), 128, uintptr(winip.Pointer(&page)), uintptr(winip.Pointer(&n)))
		if err = winStatus(enumFilters.Name, code); err != nil {
			return count, err
		}
		for _, rule := range unsafe.Slice(page, n) { //nolint:gosec // G103: FwpmFilterEnum0 supplies a counted array valid until FwpmFreeMemory0.
			if rule.sub != keys.Sublayer || rule.provider == nil || *rule.provider != keys.Provider {
				continue
			}
			code, _, _ = filterDelete.Call(h, uintptr(rule.id))
			if err = winStatus(filterDelete.Name, code); err != nil {
				break
			}
			count++
		}
		if page != nil {
			_, _, _ = freeWFP.Call(uintptr(winip.Pointer(&page)))
		}
		if n == 0 || err != nil {
			return count, err
		}
	}
}

func removeObjects(h uintptr, keys wfpKeys, layers []windows.GUID) (int, error) {
	count, err := removeFilters(h, keys, layers)
	if err != nil {
		return 0, err
	}
	code, _, _ := sublayerDelete.Call(h, uintptr(winip.Pointer(&keys.Sublayer)))
	if code != uintptr(windows.FWP_E_SUBLAYER_NOT_FOUND) && code != 0 {
		return 0, winStatus(sublayerDelete.Name, code)
	}
	code, _, _ = providerDelete.Call(h, uintptr(winip.Pointer(&keys.Provider)))
	if code != uintptr(windows.FWP_E_PROVIDER_NOT_FOUND) && code != 0 {
		return 0, winStatus(providerDelete.Name, code)
	}
	return count, nil
}

func (f *firewall) replace(p *policy, peers []netip.AddrPort, block bool) error {
	keys := firewallKeys(p.cfg.PriorityBase)
	name, err := windows.UTF16PtrFromString("tunx exit guard")
	if err != nil {
		return err
	}
	// BFE re-enables persistent filters at startup for auto-start providers.
	service, err := windows.UTF16PtrFromString("BFE")
	if err != nil {
		return err
	}
	var ids []uint64
	return withEngine(func(h uintptr) error {
		err := transaction(h, func() error {
			if p.log.Anchor {
				if !p.log.Firewall.of(keys) {
					return fmt.Errorf("tunx: WFP journal does not match policy %d", p.cfg.PriorityBase)
				}
				if _, e := removeFilters(h, keys, connectLayers[:]); e != nil {
					return e
				}
			}
			pr := provider{key: keys.Provider, display: displayData{name: name}, flags: 1, service: service}
			code, _, _ := providerAdd.Call(h, uintptr(winip.Pointer(&pr)), 0)
			if code != 0 && (!p.log.Anchor || code != uintptr(windows.FWP_E_ALREADY_EXISTS)) {
				return winStatus(providerAdd.Name, code)
			}
			sub := sublayer{key: keys.Sublayer, display: pr.display, flags: 1, provider: &keys.Provider, weight: 0xffff}
			code, _, _ = sublayerAdd.Call(h, uintptr(winip.Pointer(&sub)), 0)
			if code != 0 && (!p.log.Anchor || code != uintptr(windows.FWP_E_ALREADY_EXISTS)) {
				return winStatus(sublayerAdd.Name, code)
			}
			var e error
			ids, e = installFilters(h, p, keys, name, peers, block)
			if e != nil {
				return e
			}
			if old := p.log; !old.Anchor || block && !old.Firewall.Block {
				p.log.Anchor, p.log.Firewall = true, keys.journal()
				p.log.Firewall.Block = block
				if e = p.save(); e != nil {
					p.log.Anchor, p.log.Firewall = old.Anchor, old.Firewall
					return e
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		f.ids = ids
		if p.log.Firewall.Block && !block {
			p.log.Firewall.Block = false
			return p.save()
		}
		return nil
	})
}

func newWFPFilter(keys wfpKeys, name *uint16, layer windows.GUID, block, permit bool, conds []condition) wfpFilter {
	action, weight := uint32(fwpBlock), uintptr(0)
	if permit {
		action, weight = fwpPermit, 15
	}
	filter := wfpFilter{display: displayData{name: name}, layer: layer, sub: keys.Sublayer, provider: &keys.Provider, weight: wfpValue{fwpUint8, weight}, count: uint32(len(conds)), action: action}
	if block {
		filter.flags = filterPersistent
	}
	if len(conds) > 0 {
		filter.conditions = &conds[0]
	}
	return filter
}

func installFilters(h uintptr, p *policy, keys wfpKeys, name *uint16, peers []netip.AddrPort, block bool) ([]uint64, error) {
	var err error
	var app *byteBlob
	if len(peers) > 0 {
		path16, e := executablePath()
		if e != nil {
			return nil, e
		}
		code, _, _ := appIDFromFile.Call(uintptr(winip.Pointer(path16)), uintptr(winip.Pointer(&app)))
		if code != 0 {
			return nil, winStatus(appIDFromFile.Name, code)
		}
		defer func() { _, _, _ = freeWFP.Call(uintptr(winip.Pointer(&app))) }()
	}
	var ids []uint64
	for _, layer := range connectLayers {
		install := func(filter wfpFilter) error {
			var id uint64
			status, _, _ := filterAdd.Call(h, uintptr(winip.Pointer(&filter)), 0, uintptr(winip.Pointer(&id)))
			if status != 0 {
				return winStatus(filterAdd.Name, status)
			}
			ids = append(ids, id)
			return nil
		}
		add := func(permit bool, conds ...condition) error {
			return install(newWFPFilter(keys, name, layer, block, permit, conds))
		}
		if err = add(true, condition{conditionFlags, 6, wfpValue{fwpUint32, 1}}); err != nil {
			return nil, err
		} // IS_LOOPBACK, FLAGS_ALL_SET
		for _, link := range sortedLinks(p) {
			var pin runtime.Pinner
			pin.Pin(&link)
			err = add(true, condition{localInterface, 0, wfpValue{fwpUint64, uintptr(winip.Pointer(&link))}})
			pin.Unpin()
			if err != nil {
				return nil, err
			}
		}
		for _, peer := range peers {
			a := peer.Addr()
			if a.Is4() != (layer == connect4) {
				continue
			}
			var pin runtime.Pinner
			var address wfpValue
			if a.Is4() {
				b := a.As4()
				address = wfpValue{fwpUint32, uintptr(binary.BigEndian.Uint32(b[:]))}
			} else {
				b := a.As16()
				pin.Pin(&b)
				address = wfpValue{fwpByteArray16, uintptr(winip.Pointer(&b))}
			}
			for _, proto := range []uintptr{windows.IPPROTO_TCP, windows.IPPROTO_UDP} {
				err = add(true, condition{appID, 0, wfpValue{12, uintptr(winip.Pointer(app))}}, condition{remoteAddress, 0, address}, condition{remotePort, 0, wfpValue{fwpUint16, uintptr(peer.Port())}}, condition{ipProtocol, 0, wfpValue{fwpUint8, proto}})
				if err != nil {
					break
				}
			}
			pin.Unpin()
			if err != nil {
				return nil, err
			}
		}
		if block {
			if err = add(false); err != nil {
				return nil, err
			}
		}
		var pin runtime.Pinner
		for _, filter := range portFilters(&pin, keys, name, layer, p.live.LocalNetworks, block) {
			if err = install(filter); err != nil {
				break
			}
		}
		pin.Unpin()
		if err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// portFilters are the filters below the exceptions of the guard. Without the
// block only DNS is stopped. With it the local networks are let through, and
// above that DNS is stopped there as well.
func portFilters(pin *runtime.Pinner, keys wfpKeys, name *uint16, layer windows.GUID, local []netip.Prefix, block bool) []wfpFilter {
	var out []wfpFilter
	for _, n := range local {
		if block && n.Addr().Is4() == (layer == connect4) {
			filter := newWFPFilter(keys, name, layer, block, true, []condition{prefixCondition(pin, remoteAddress, n)})
			filter.weight.value = 5
			out = append(out, filter)
		}
	}
	if block && len(out) == 0 {
		return nil
	}
	for _, proto := range []uintptr{windows.IPPROTO_TCP, windows.IPPROTO_UDP} {
		filter := newWFPFilter(keys, name, layer, block, false, []condition{{remotePort, 0, wfpValue{fwpUint16, 53}}, {ipProtocol, 0, wfpValue{fwpUint8, proto}}})
		filter.weight.value = 10
		out = append(out, filter)
	}
	return out
}

// The kernel derives a flow's application ID from the long image path. A
// process started through an 8.3 alias (such as a short TEMP directory)
// reports that alias, which would yield an ID no flow ever matches.
func executablePath() (*uint16, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	short, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(short, &buf[0], uint32(len(buf)))
		if err != nil {
			return nil, winError("GetLongPathNameW", err)
		}
		if n < uint32(len(buf)) {
			return &buf[0], nil
		}
		buf = make([]uint16, n)
	}
}

func flushAnchor(p *policy) (int, error) {
	if !p.log.Firewall.of(firewallKeys(p.cfg.PriorityBase)) {
		return 0, errors.New("tunx: WFP journal ownership mismatch")
	}
	var count int
	err := withEngine(func(h uintptr) error {
		return transaction(h, func() error {
			var e error
			count, e = removeObjects(h, firewallKeys(p.cfg.PriorityBase), connectLayers[:])
			return e
		})
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (f *firewall) close(p *policy) error {
	if !p.log.Anchor {
		return nil
	}
	if _, err := flushAnchor(p); err != nil {
		return err
	}
	p.log.Anchor = false
	f.ids = nil
	return p.save()
}
