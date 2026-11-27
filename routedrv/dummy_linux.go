//go:build linux

package routedrv

import (
	"errors"
	"net/netip"
	"sync"

	"github.com/djylb/tunx/internal/rtnl"
)

// CanManageLinks reports whether the caller has CAP_NET_ADMIN.
func CanManageLinks() bool { return rtnl.HasCap(rtnl.CapNetAdmin) }

// OpenDummy creates and brings up a tagged dummy interface with one address.
// The returned function removes the interface.
func OpenDummy(name string, addr netip.Prefix) (func() error, error) {
	if !addr.IsValid() {
		return nil, errors.New("tunx: invalid dummy address")
	}
	ifi, err := rtnl.AddDummy(name)
	if err != nil {
		return nil, err
	}
	cfg := rtnl.IfConfig{Index: ifi.Index}
	if err = cfg.Bind(); err != nil {
		return nil, errors.Join(err, rtnl.DelLink(ifi.Index))
	}
	remove := sync.OnceValue(func() error { defer cfg.Close(); return cfg.RemoveDummy(name) })
	if _, err = cfg.Set(1, []netip.Prefix{addr}, nil); err == nil {
		err = rtnl.LinkUp(ifi.Index)
	}

	if err != nil {
		return nil, errors.Join(err, remove())
	}
	return remove, nil
}

// RemoveDummy recovers the tagged dummy interface created for name.
func RemoveDummy(name string) error { return rtnl.DeleteTaggedLinks("dummy", rtnl.DummyAlias(name)) }
