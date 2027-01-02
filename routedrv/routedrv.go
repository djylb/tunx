// Package routedrv supplies platform factories for device routing policies
// and DNS and egress guards. These facilities are available on Linux, macOS and Windows.
//
// # Order
//
// Use one tunx.RouteConfig for everything. [Claim] first: it removes what a
// crashed run left. Then open the [Guard], then a [Router] for the tunnel.
// At the end close the routers, then the guard, then release the claim. If
// only the cleanup is wanted, call [Recover].
//
// Every socket that carries the tunnel needs [BindSocket], in the Control of
// net.Dialer and net.ListenConfig, also after a reconnect and for
// unconnected UDP. List the peers in TransportPeers: a route that covers one
// gets an exception for it. The exception comes only once the host itself
// has a way to the peer, so a socket without the binding can loop. Run
// Router.Watch while the policy is active. It repairs missing routes; on macOS
// and Windows it also checks the guard.
//
// A throw prefix stays on the path of the host. The longer prefix wins, and
// throw wins a tie.
//
// # Systems
//
// Linux uses a routing table of its own and policy rules, and marks the
// transport sockets. The guard sends DNS into the tunnel and blocks the rest
// with an unreachable table. Routers of one claim share the rules and one
// guard. Several programs in a network namespace need separate tables and
// priorities. [TableRouter] opens routers for route sets with separate
// owners.
//
// macOS uses the main table and binds the transport sockets to the uplink.
// The guard is a PF anchor below "tunx/", which is reserved for this
// package. Its hook is the first filter rule, is restored after a reload of
// the ruleset and stays, empty, after the cleanup. PF must not skip the
// uplink. Packets that arrive on another interface can be steered into the
// tunnel: see [tunx.SteerRouter]. Those rules share the anchor.
//
// Windows uses IP Helper routes, sets the metric of the tunnel interface to
// 1 while it has a plan, and binds the transport sockets to the uplink. The
// guard is a set of WFP filters. They survive the process until [Claim] or
// [Recover] removes them.
//
// On macOS and Windows a foreign host route that cannot be overridden is an
// error. If the routes cannot be removed at the end, journal and guard stay
// for the next recovery.
//
// # Guard
//
// It blocks DNS on port 53 past the tunnel. With the kill switch it blocks
// everything else too, on macOS and Windows also the LAN; loopback, the
// tunnel and the transport peers stay open, on macOS neighbor discovery and
// DHCP as well. Windows permits the peers to the executable of the guard
// only, macOS to all processes of its user.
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
func Claim(c tunx.RouteConfig) (release func(), swept Swept, err error) { return claim(c, false) }

// ClaimKeepingBlock is Claim for a program that is going to block again. If
// the previous owner ended without closing a guard that blocks, the block
// stays, for the devices and peers of c, until the first guard that Guard
// opens under this claim takes its place in one step, whether that one blocks
// or not. A claim released before leaves the block. Recover ends it.
func ClaimKeepingBlock(c tunx.RouteConfig) (release func(), swept Swept, err error) {
	return claim(c, true)
}

// Recover acquires, sweeps and releases an inactive policy.
func Recover(c tunx.RouteConfig) (Swept, error) {
	release, swept, err := Claim(c)
	if err == nil {
		release()
	}
	return swept, err
}

// RecoverFailOpen is Recover except for what the policy has to block: a guard
// that blocks stays in force, and packets of steering entries with Retain are
// dropped instead of following the routes of the host. ClaimKeepingBlock goes
// on from there, Claim and Recover end it. It is for a process that sees the
// owner of a policy end without closing it, and for a program that starts and
// does not know yet whether it is going to block. It fails with fs.ErrExist
// while the policy is claimed.
func RecoverFailOpen(c tunx.RouteConfig) (Swept, error) { return recoverFailOpen(c) }

// BlockKept reports whether an owner that ended without closing its guard left
// the host blocked, as RecoverFailOpen does. It changes nothing, and fails with
// fs.ErrExist while the policy is claimed.
func BlockKept(c tunx.RouteConfig) (bool, error) { return blockKept(c) }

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
//
// next replaces the whole policy: a nil list removes all peers, listeners or
// local networks. Invalid settings fail before any change. When TunnelLocal changes, other traffic
// of the host is blocked for a moment, also without a guard, so expect
// unrelated connections to pause. If that is interrupted, the error says
// whether the block is in place; keep the claim and call again with the same
// policy.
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

// TransportPaths answers TransportInterface for many destinations out of one
// reading of the routes of the host. Read it again after those change.
type TransportPaths struct {
	find func(netip.Addr) (int, error)
}

// ReadTransportPaths reads the routes of the host.
func ReadTransportPaths(c tunx.RouteConfig) (TransportPaths, error) {
	if err := c.Validate(); err != nil {
		return TransportPaths{}, err
	}
	find, err := transportPaths(c)
	return TransportPaths{find}, err
}

// Interface makes no system call. An address with a zone names its interface
// itself and is refused.
func (p TransportPaths) Interface(addr netip.Addr) (int, error) {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.Zone() != "" {
		return 0, errors.New("tunx: invalid transport destination")
	}
	return p.find(addr)
}

func sameConfig(a, b tunx.RouteConfig) bool {
	return a.Table == b.Table && a.BlockTable == b.BlockTable && a.PriorityBase == b.PriorityBase && a.OwnerTables == b.OwnerTables &&
		a.Mark == b.Mark && a.TunnelLocal == b.TunnelLocal && slices.Equal(a.TransportPeers, b.TransportPeers) && slices.Equal(a.Listeners, b.Listeners) && slices.Equal(a.LocalNetworks, b.LocalNetworks) &&
		reflect.ValueOf(a.Report) == reflect.ValueOf(b.Report) //nolint:govet // reflectvaluecompare: compare callback identity, including closure data.
}
