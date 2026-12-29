package tunx

import (
	"fmt"
	"net/netip"
)

// Plan is the complete contribution of one Source to a shared interface.
// An otherwise empty Plan withdraws that source. Exclude keeps matching
// destinations out of the direct routes, including more specific routes.
// DNS is the ordered list of per-interface name servers.
//
// Exclude acts only on this interface: name the current local ranges again
// when the LAN changes. A default route is installed as more specific
// prefixes, so that the one of the host stays. DNS servers are for devices
// that support them, and all sources with a list must name the same one. A
// server list that somebody else set on the interface is never overwritten.
// Add routes to the servers if they need one.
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
//
// Give each connection that shares the device a [Plan].Source of its own. To
// hand something over in one step, pass the plan that gives it up and the
// one that takes it together. The first Switch replaces the plan of
// Configure; withdraw all sources before using Configure again.
//
// New addresses and routes are installed and read back before old ones go,
// so connections over what stays are not interrupted. Other programs can see
// the states in between. A contradiction between sources is a
// [ConflictError] before any change: other masks for one address, other
// preferred sources or DNS lists, a source address that would vanish, an
// exclusion that hits a route of another source. If a step fails, the
// previous state is restored and the error is a [SwitchError]; if its
// Rollback is set, switch again before relying on the old state.
type Switcher interface {
	Switch(version uint64, plans ...Plan) (Applied, error)
}

// ConflictError identifies two incompatible requests, before any system change.
// Both names can be equal for a contradiction within one source.
type ConflictError struct {
	Source, Other string
	Item          string
}

// Error names both sources and the item they disagree on.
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

// Error describes the failed operation and any rollback failure.
func (e *SwitchError) Error() string {
	msg := fmt.Sprintf("tunx: %s: %v", e.Operation, e.Err)
	if e.Rollback != nil {
		msg += "; rollback: " + e.Rollback.Error()
	}
	return msg
}

// Unwrap returns the operation error followed by the rollback error, if any.
func (e *SwitchError) Unwrap() []error {
	if e.Rollback != nil {
		return []error{e.Err, e.Rollback}
	}
	return []error{e.Err}
}
