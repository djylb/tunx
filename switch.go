package tunx

import (
	"fmt"
	"net/netip"
)

// Plan is the complete contribution of one Source to a shared interface.
// An otherwise empty Plan withdraws that source. Exclude keeps matching
// destinations out of the direct routes, including more specific routes.
// DNS is the ordered list of per-interface name servers.
type Plan struct {
	Source    string
	Addresses []netip.Prefix
	Routes    []Route
	Exclude   []netip.Prefix
	DNS       []netip.Addr
}

// Switcher replaces the named sources together on a live device. Omitted
// sources remain in effect. Versions increase across the whole device.
// A failed switch can be retried at the same version. Only a verified
// commit returns a nonzero Applied. Switch serializes with Configure.
type Switcher interface {
	Switch(version uint64, plans ...Plan) (Applied, error)
}

// ConflictError identifies two incompatible requests, before any system change.
// Both names can be equal for a contradiction within one source.
type ConflictError struct {
	Source, Other string
	Item          string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("tunx: %q and %q conflict on %s", e.Source, e.Other, e.Item)
}

// SwitchError reports the failed operation and, separately, any failure
// to restore the previous state. Both causes participate in errors.Is.
type SwitchError struct {
	Operation string
	Err       error
	Rollback  error
}

func (e *SwitchError) Error() string {
	msg := fmt.Sprintf("tunx: %s: %v", e.Operation, e.Err)
	if e.Rollback != nil {
		msg += "; rollback: " + e.Rollback.Error()
	}
	return msg
}

func (e *SwitchError) Unwrap() []error {
	if e.Rollback != nil {
		return []error{e.Err, e.Rollback}
	}
	return []error{e.Err}
}
