// Package routedrv supplies platform factories for device routing policies
// and DNS and egress guards. These facilities are available on Linux, macOS and Windows.
package routedrv

import (
	"errors"
	"reflect"
	"slices"
	"syscall"

	"github.com/djylb/tunx"
)

// Router builds a factory whose devices share the policy rules.
func Router(c tunx.RouteConfig) (tunx.RouterFunc, error) { return router(c) }

// Supported reports whether this platform implements policy routing.
func Supported() (ok bool, why string) { return supported() }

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

func socketOption(conn syscall.RawConn, set func(uintptr) error) error {
	var sockErr error
	if err := conn.Control(func(fd uintptr) { sockErr = set(fd) }); err != nil {
		return err
	}
	return sockErr
}

func sameConfig(a, b tunx.RouteConfig) bool {
	return a.Table == b.Table && a.BlockTable == b.BlockTable && a.PriorityBase == b.PriorityBase &&
		a.Mark == b.Mark && a.TunnelLocal == b.TunnelLocal && slices.Equal(a.TransportPeers, b.TransportPeers) &&
		reflect.ValueOf(a.Report) == reflect.ValueOf(b.Report) //nolint:govet // reflectvaluecompare: compare callback identity, including closure data.
}
