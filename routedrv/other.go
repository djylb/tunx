//go:build !linux && !darwin && (!windows || (!amd64 && !arm64))

package routedrv

import (
	"net/netip"
	"syscall"

	"github.com/djylb/tunx"
)

func router(_ tunx.RouteConfig) (tunx.RouterFunc, error) { return nil, tunx.ErrNoDriver }

func supported() (bool, string) {
	return false, "policy routing is available on Linux, macOS and 64-bit Windows (amd64 and arm64)"
}

func privileged() (tunx.Lack, string) { return tunx.LackUnsupported, "" }

func guard(_ tunx.RouteConfig) (tunx.GuardFunc, error) { return nil, tunx.ErrNoDriver }

func claim(tunx.RouteConfig, bool) (func(), Swept, error) { return nil, Swept{}, tunx.ErrNoDriver }

func recoverWithin(tunx.RouteConfig, tunx.TableRange) (Swept, error) {
	return Swept{}, tunx.ErrNoDriver
}

func bindSocket(_ tunx.RouteConfig, _ string, _ int, _ syscall.RawConn) error {
	return tunx.ErrNoDriver
}

func updatePolicy(tunx.RouteConfig, tunx.RoutePolicy) error        { return tunx.ErrNoDriver }
func transportInterface(tunx.RouteConfig, netip.Addr) (int, error) { return 0, tunx.ErrNoDriver }

func transportPaths(tunx.RouteConfig) (func(netip.Addr) (int, error), error) {
	return nil, tunx.ErrNoDriver
}

func blockKept(tunx.RouteConfig) (bool, error) { return false, tunx.ErrNoDriver }

func recoverFailOpen(tunx.RouteConfig) (Swept, error) { return Swept{}, tunx.ErrNoDriver }
