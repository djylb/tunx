// Package routedrv supplies platform factories for device routing policies
// and DNS and egress guards. These facilities are available on Linux.
package routedrv

import "github.com/djylb/tunx"

// Router builds a factory whose devices share the policy rules.
func Router(c tunx.RouteConfig) (tunx.RouterFunc, error) { return router(c) }

// Supported reports whether this platform implements policy routing.
func Supported() (ok bool, why string) { return supported() }

// Guard builds a factory for the DNS guard and optional kill switch.
func Guard(c tunx.RouteConfig) (tunx.GuardFunc, error) { return guard(c) }

// Swept counts the rules and routes removed during recovery.
type Swept struct{ Rules, Routes int }

// Claim exclusively binds the policy's priority band in this network namespace
// and sweeps its rules and dedicated tables. Hold it until all users close.
// The abstract Unix socket coordinates cooperating processes. Any process in
// the namespace can reserve the name, and privileged peers can change rules.
// The kernel releases the socket when the last descriptor closes.
func Claim(c tunx.RouteConfig) (release func(), swept Swept, err error) { return claim(c) }
