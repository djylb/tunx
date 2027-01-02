//go:build windows && (amd64 || arm64)

package routedrv

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"unsafe"

	"github.com/djylb/tunx/internal/winip"
	"golang.org/x/sys/windows"
)

var (
	forwardLayers      = []windows.GUID{guid("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4"), guid("7b964818-19c7-493a-b71f-832c3684d28c")}
	forwardInterface   = guid("1076b8a5-6323-4c5e-9810-e8d3fc9e6136")
	sourceAddress      = guid("ae96897e-2e94-4bc9-b313-b27ee80e574d")
	destinationAddress = guid("2d79133b-b390-45c6-8699-acaceaafed33")
	getProvider        = wfp.NewProc("FwpmProviderGetByKey0")
)

// ForwardRule permits one direction between two interface LUIDs.
type ForwardRule struct {
	Source, Destination netip.Prefix
	Incoming, Outgoing  uint64
}

func (r ForwardRule) valid() bool {
	return r.Incoming != 0 && r.Outgoing != 0 && r.Incoming != r.Outgoing &&
		r.Source.Bits() > 0 && r.Destination.Bits() > 0 && r.Source == r.Source.Masked() && r.Destination == r.Destination.Masked() &&
		!r.Source.Addr().Is4In6() && !r.Destination.Addr().Is4In6() && r.Source.Addr().Is4() == r.Destination.Addr().Is4()
}

// ForwardInterface identifies a single IP interface across changes of index.
type ForwardInterface struct {
	GUID string
	LUID uint64
	IPv6 bool
}

// LookupForwardInterface resolves the interface before recording ownership.
func LookupForwardInterface(name string, ipv6 bool) (ForwardInterface, error) {
	id, err := interfaceID(name)
	if err != nil {
		return ForwardInterface{}, err
	}
	g, err := metricGUID(id)
	return ForwardInterface{g, id, ipv6}, err
}

func (f ForwardInterface) row() (windows.MibIpInterfaceRow, error) {
	g, err := metricGUID(f.LUID)
	if err != nil {
		return windows.MibIpInterfaceRow{}, err
	}
	if g != f.GUID {
		return windows.MibIpInterfaceRow{}, windows.ERROR_NOT_FOUND
	}
	return metricRow(f.LUID, !f.IPv6)
}

// Forwarding reads the active forwarding flag.
func (f ForwardInterface) Forwarding() (bool, error) {
	row, err := f.row()
	return row.ForwardingEnabled != 0, err
}

// SetForwarding changes only the active interface and verifies the result.
func (f ForwardInterface) SetForwarding(on bool) error {
	row, err := f.row()
	if err != nil || (row.ForwardingEnabled != 0) == on {
		return err
	}
	row.ForwardingEnabled = 0
	if on {
		row.ForwardingEnabled = 1
	}
	if err = winip.SetInterface(&row); err != nil {
		return err
	}
	got, err := f.Forwarding()
	if err == nil && got != on {
		return errors.New("tunx: forwarding readback mismatch")
	}
	return err
}

// ForwardGuard blocks the forwarded packets that arrive on an interface, or
// those that leave through it if Outgoing is set.
type ForwardGuard struct {
	Interface ForwardInterface
	Outgoing  bool
}

func (g ForwardGuard) filter() ForwardRule {
	if g.Outgoing {
		return ForwardRule{Outgoing: g.Interface.LUID}
	}
	return ForwardRule{Incoming: g.Interface.LUID}
}

// ForwardPolicy names a private WFP provider and sublayer. The caller serializes
// read/replace and owns restoration of interface flags before removing guards.
type ForwardPolicy struct{ Provider, Sublayer windows.GUID }

// State reads the boot-scoped ownership record stored with the filters.
func (p ForwardPolicy) State() ([]byte, error) {
	var out []byte
	err := withEngine(func(h uintptr) error {
		var pr *provider
		code, _, _ := getProvider.Call(h, uintptr(winip.Pointer(&p.Provider)), uintptr(winip.Pointer(&pr)))
		if code == uintptr(windows.FWP_E_PROVIDER_NOT_FOUND) {
			return nil
		}
		if err := winStatus(getProvider.Name, code); err != nil {
			return err
		}
		defer func() { _, _, _ = freeWFP.Call(uintptr(winip.Pointer(&pr))) }()
		out = slices.Clone(unsafe.Slice(pr.data.data, pr.data.size)) //nolint:gosec // G103: the engine returns a counted blob valid until FwpmFreeMemory0.
		return nil
	})
	return out, err
}

// Replace atomically replaces the record and all rules, blocking the forwarded
// packets that a guard covers and no rule permits. Soft permits respect other sublayers.
// Nonpersistent objects survive a process crash but not a reboot. An empty
// record removes the policy after the caller has restored the interfaces.
func (p ForwardPolicy) Replace(state []byte, guard []ForwardGuard, rules []ForwardRule) error {
	if len(state) == 0 && (len(guard) != 0 || len(rules) != 0) || uint64(len(state)) > 0xffffffff {
		return windows.ERROR_INVALID_PARAMETER
	}
	keys := wfpKeys(p)
	name, err := windows.UTF16PtrFromString("tunx forwarding")
	if err != nil {
		return err
	}
	return withEngine(func(h uintptr) error {
		return transaction(h, func() error {
			if _, e := removeObjects(h, keys, forwardLayers); e != nil || len(state) == 0 {
				return e
			}
			pr := provider{key: p.Provider, display: displayData{name: name}, data: byteBlob{uint32(len(state)), &state[0]}}
			code, _, _ := providerAdd.Call(h, uintptr(winip.Pointer(&pr)), 0)
			if e := winStatus(providerAdd.Name, code); e != nil {
				return e
			}
			sub := sublayer{key: p.Sublayer, display: pr.display, provider: &p.Provider, weight: 0xffff}
			code, _, _ = sublayerAdd.Call(h, uintptr(winip.Pointer(&sub)), 0)
			if e := winStatus(sublayerAdd.Name, code); e != nil {
				return e
			}
			for _, g := range guard {
				if g.Interface.LUID == 0 {
					return windows.ERROR_INVALID_PARAMETER
				}
				if e := addForward(h, keys, name, g.filter(), g.Interface.IPv6); e != nil {
					return e
				}
			}
			for _, r := range rules {
				if !r.valid() {
					return windows.ERROR_INVALID_PARAMETER
				}
				if e := addForward(h, keys, name, r, r.Source.Addr().Is6()); e != nil {
					return e
				}
			}
			return nil
		})
	})
}

func addForward(h uintptr, keys wfpKeys, name *uint16, r ForwardRule, v6 bool) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	filter := forwardFilter(&pin, keys, name, r, v6)
	code, _, _ := filterAdd.Call(h, uintptr(winip.Pointer(&filter)), 0, 0)
	return winStatus(filterAdd.Name, code)
}

func forwardFilter(pin *runtime.Pinner, keys wfpKeys, name *uint16, r ForwardRule, v6 bool) wfpFilter {
	layer := forwardLayers[0]
	if v6 {
		layer = forwardLayers[1]
	}
	link := func(key windows.GUID, id uint64) condition {
		pin.Pin(&id)
		return condition{key, 0, wfpValue{fwpUint64, uintptr(winip.Pointer(&id))}}
	}
	permit := r.Incoming != 0 && r.Outgoing != 0
	var conds []condition
	if permit {
		conds = append(conds, prefixCondition(pin, sourceAddress, r.Source), prefixCondition(pin, destinationAddress, r.Destination))
	}
	if r.Incoming != 0 {
		conds = append(conds, link(localInterface, r.Incoming))
	}
	if r.Outgoing != 0 {
		conds = append(conds, link(forwardInterface, r.Outgoing))
	}
	return newWFPFilter(keys, name, layer, false, permit, conds)
}

func prefixCondition(pin *runtime.Pinner, key windows.GUID, p netip.Prefix) condition {
	if p.Addr().Is6() {
		v := struct {
			addr [16]byte
			bits uint8
		}{p.Addr().As16(), uint8(p.Bits())}
		pin.Pin(&v)
		return condition{key, 0, wfpValue{0x101, uintptr(winip.Pointer(&v))}}
	}
	b := p.Addr().As4()
	v := [2]uint32{binary.BigEndian.Uint32(b[:]), ^uint32(0) << (32 - p.Bits())}
	pin.Pin(&v)
	return condition{key, 0, wfpValue{0x100, uintptr(winip.Pointer(&v))}}
}
