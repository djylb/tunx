//go:build windows && (amd64 || arm64)

package routedrv

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"runtime"

	"golang.org/x/sys/windows"

	"github.com/djylb/tunx/internal/winip"
)

var (
	wfp           = windows.NewLazySystemDLL("fwpuclnt.dll")
	engineOpen    = wfp.NewProc("FwpmEngineOpen0")
	appIDFromFile = wfp.NewProc("FwpmGetAppIdFromFileName0")
	freeWFP       = wfp.NewProc("FwpmFreeMemory0")
	engineClose   = wfp.NewProc("FwpmEngineClose0")
	txnBegin      = wfp.NewProc("FwpmTransactionBegin0")
	txnCommit     = wfp.NewProc("FwpmTransactionCommit0")
	txnAbort      = wfp.NewProc("FwpmTransactionAbort0")
	sublayerAdd   = wfp.NewProc("FwpmSubLayerAdd0")
	filterAdd     = wfp.NewProc("FwpmFilterAdd0")
	filterDelete  = wfp.NewProc("FwpmFilterDeleteById0")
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
type wfpSession struct {
	_       windows.GUID // session key
	display displayData
	flags   uint32
	_, _    uint32 // transaction timeout, PID
	_       *windows.SID
	_       *uint16 // username
	_       int32   // kernelMode
}
type byteBlob struct {
	_ uint32 // size
	_ *byte  // data
}
type sublayer struct {
	key     windows.GUID
	display displayData
	_       uint32        // flags
	_       *windows.GUID // provider
	_       byteBlob      // provider data
	weight  uint16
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
type wfpFilter struct {
	_          windows.GUID // filter key
	display    displayData
	_          uint32        // flags
	_          *windows.GUID // provider
	_          byteBlob      // provider data
	layer, sub windows.GUID
	weight     wfpValue
	count      uint32
	conditions *condition
	action     uint32
	_          windows.GUID // action key
	_          uint32       // context union alignment
	context    windows.GUID
	_          *windows.GUID // reserved
	_          uint64        // filter ID
	_          wfpValue      // effective weight
}

const (
	fwpUint8       = 1
	fwpUint16      = 2
	fwpUint32      = 3
	fwpUint64      = 4
	fwpByteArray16 = 11
	fwpBlock       = 0x1001
	fwpPermit      = 0x1002
)

type firewall struct {
	engine windows.Handle
	sub    windows.GUID
	ids    []uint64
	name   *uint16
}

func (f *firewall) open() error {
	var err error
	f.sub, err = windows.GenerateGUID()
	if err != nil {
		return err
	}
	f.name, err = windows.UTF16PtrFromString("tunx exit guard")
	if err != nil {
		return err
	}
	session := wfpSession{display: displayData{name: f.name}, flags: 1}                                          // FWPM_SESSION_FLAG_DYNAMIC
	code, _, _ := engineOpen.Call(0, 10, 0, uintptr(winip.Pointer(&session)), uintptr(winip.Pointer(&f.engine))) // RPC_C_AUTHN_WINNT
	if err = winStatus(code); err != nil {
		return err
	}
	sub := sublayer{key: f.sub, display: session.display, weight: 0xffff}
	code, _, _ = sublayerAdd.Call(uintptr(f.engine), uintptr(winip.Pointer(&sub)), 0)
	return winStatus(code)
}

// A transaction replaces both address families and all exceptions together.
// Soft permits only override the block in our private sublayer.
func (f *firewall) replace(p *policy, peers []netip.AddrPort, block bool) (err error) {
	if f.engine == 0 {
		if err = f.open(); err != nil {
			return err
		}
	}
	h := uintptr(f.engine)
	code, _, _ := txnBegin.Call(h, 0)
	if err = winStatus(code); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			code, _, _ = txnAbort.Call(h)
			err = errors.Join(err, winStatus(code))
		}
	}()
	for _, id := range f.ids {
		code, _, _ = filterDelete.Call(h, uintptr(id))
		if err = winStatus(code); err != nil {
			return err
		}
	}
	var app *byteBlob
	if len(peers) > 0 {
		path, e := os.Executable()
		if e != nil {
			return e
		}
		path16, e := windows.UTF16PtrFromString(path)
		if e != nil {
			return e
		}
		code, _, _ = appIDFromFile.Call(uintptr(winip.Pointer(path16)), uintptr(winip.Pointer(&app)))
		if code != 0 {
			return winStatus(code)
		}
		defer func() { _, _, _ = freeWFP.Call(uintptr(winip.Pointer(&app))) }()
	}
	var ids []uint64
	for _, layer := range []windows.GUID{connect4, connect6} {
		add := func(permit bool, conds ...condition) error {
			action, weight := uint32(fwpBlock), uintptr(0)
			if permit {
				action, weight = fwpPermit, 15
			}
			filter := wfpFilter{display: displayData{name: f.name}, layer: layer, sub: f.sub, weight: wfpValue{fwpUint8, weight}, count: uint32(len(conds)), action: action}
			if len(conds) > 0 {
				filter.conditions = &conds[0]
			}
			var id uint64
			status, _, _ := filterAdd.Call(h, uintptr(winip.Pointer(&filter)), 0, uintptr(winip.Pointer(&id)))
			if status != 0 {
				return winStatus(status)
			}
			ids = append(ids, id)
			return nil
		}
		if err = add(true, condition{conditionFlags, 6, wfpValue{fwpUint32, 1}}); err != nil {
			return err
		} // IS_LOOPBACK, FLAGS_ALL_SET
		for _, link := range sortedLinks(p) {
			var pin runtime.Pinner
			pin.Pin(&link)
			err = add(true, condition{localInterface, 0, wfpValue{fwpUint64, uintptr(winip.Pointer(&link))}})
			pin.Unpin()
			if err != nil {
				return err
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
				return err
			}
		}
		if block {
			err = add(false)
		} else {
			for _, proto := range []uintptr{windows.IPPROTO_TCP, windows.IPPROTO_UDP} {
				err = add(false, condition{remotePort, 0, wfpValue{fwpUint16, 53}}, condition{ipProtocol, 0, wfpValue{fwpUint8, proto}})
				if err != nil {
					break
				}
			}
		}
		if err != nil {
			return err
		}
	}
	code, _, _ = txnCommit.Call(h)
	if err = winStatus(code); err != nil {
		return err
	}
	f.ids = ids
	return nil
}

func (f *firewall) close(_ *policy) error {
	if f.engine == 0 {
		return nil
	}
	code, _, _ := engineClose.Call(uintptr(f.engine))
	if err := winStatus(code); err != nil {
		return err
	}
	f.engine = 0
	f.ids = nil
	return nil
}
