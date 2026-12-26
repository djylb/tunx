// Package routedrv supplies platform factories for device routing policies
// and DNS and egress guards. These facilities are available on Linux, macOS and Windows.
package routedrv

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"syscall"

	"github.com/djylb/tunx"
)

// Router builds a factory whose devices share the policy rules.
func Router(c tunx.RouteConfig) (tunx.RouterFunc, error) { return router(c) }

// TableRouter builds a factory of owner routers sharing the policy rules.
// Each opened router installs into one of c.OwnerTables. Policy routing
// by table is available on Linux only.
func TableRouter(c tunx.RouteConfig) (tunx.TableRouterFunc, error) { return tableRouter(c) }

// Supported reports whether this platform implements policy routing.
// Without it every factory returns tunx.ErrNoDriver; with it Privileged
// says whether this process may apply it.
func Supported() (ok bool, why string) { return supported() }

// Privileged classifies whether this process may change routes, policy
// rules and the exit guard (LackNone: it may), with what the user can
// do about it. It has no side effects; a program asks it again when its
// privileges may have changed.
func Privileged() (lack tunx.Lack, why string) {
	if ok, why := supported(); !ok {
		return tunx.LackUnsupported, why
	}
	return privileged()
}

// Guard builds a factory for the DNS guard and optional kill switch.
// On macOS, transport exceptions apply to every process with the guard's
// effective UID. A root guard permits all root processes to reach its peers.
func Guard(c tunx.RouteConfig) (tunx.GuardFunc, error) { return guard(c) }

// Swept counts the rules and routes removed during recovery.
type Swept struct{ Rules, Routes int }

// Claim acquires the host policy and recovers changes from its previous owner.
// Hold the claim until every router and guard has closed.
func Claim(c tunx.RouteConfig) (release func(), swept Swept, err error) { return claim(c) }

// Recover acquires, sweeps and releases an inactive policy.
func Recover(c tunx.RouteConfig) (Swept, error) {
	release, swept, err := Claim(c)
	if err == nil {
		release()
	}
	return swept, err
}

// RecoverWithin is Recover for a policy that lost some of its tables to other
// programs. It removes the rules of the policy, but routes only from the given
// tables: an empty range leaves them all. Tables exist on Linux only.
func RecoverWithin(c tunx.RouteConfig, tables tunx.TableRange) (Swept, error) {
	return recoverWithin(c, tables)
}

// BindSocket selects the host path for a transport socket before connect.
// network is tcp4, tcp6, udp4 or udp6 as supplied by net.Dialer.Control.
// uplink is the physical interface index on macOS and Windows. Linux uses
// the configured socket mark and ignores uplink.
func BindSocket(c tunx.RouteConfig, network string, uplink int, conn syscall.RawConn) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if conn == nil {
		return errors.New("tunx: missing socket")
	}
	return bindSocket(c, network, uplink, conn)
}

// UpdatePolicy replaces both live settings for the claim identified by its
// original configuration. It also works before opening a router. Keep the
// claim and guard open and repeat an interrupted change to finish it.
func UpdatePolicy(c tunx.RouteConfig, next tunx.RoutePolicy) error {
	return updatePolicy(c, next)
}

// TransportInterface returns the physical interface index used by BindSocket.
// Linux returns zero because it selects the original path with a socket mark.
func TransportInterface(c tunx.RouteConfig, addr netip.Addr) (int, error) {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return 0, errors.New("tunx: invalid transport destination")
	}
	if err := c.Validate(); err != nil {
		return 0, err
	}
	return transportInterface(c, addr)
}

func sameConfig(a, b tunx.RouteConfig) bool {
	return a.Table == b.Table && a.BlockTable == b.BlockTable && a.PriorityBase == b.PriorityBase && a.OwnerTables == b.OwnerTables &&
		a.Mark == b.Mark && a.TunnelLocal == b.TunnelLocal && slices.Equal(a.TransportPeers, b.TransportPeers) &&
		reflect.ValueOf(a.Report) == reflect.ValueOf(b.Report) //nolint:govet // reflectvaluecompare: compare callback identity, including closure data.
}
