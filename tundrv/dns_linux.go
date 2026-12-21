//go:build linux

package tundrv

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	resolver = "org.freedesktop.resolve1"
	linkAPI  = resolver + ".Link"
)

type linkServer struct {
	Family int32
	IP     []byte
}

// Resolve the link on the system bus only when the plan uses DNS. A
// private netns may have an unrelated link with the very same index.
func (p *platform) withLink(fn func(context.Context, dbus.BusObject) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer func() { _ = bus.Close() }()
	var path dbus.ObjectPath
	manager := bus.Object(resolver, "/org/freedesktop/resolve1")
	if err = manager.CallWithContext(ctx, resolver+".Manager.GetLink", 0, int32(p.conf.Index)).Store(&path); err != nil {
		return err
	}
	// Pin subsequent calls to the daemon whose namespace we verify.
	var owner string
	if err = bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolver).Store(&owner); err != nil {
		return err
	}
	var pid uint32
	if err = bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, owner).Store(&pid); err != nil {
		return err
	}
	ns, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return err
	}
	if p.netns == nil || !os.SameFile(ns, p.netns) {
		return errors.New("tunx: systemd-resolved is outside the TUN network namespace")
	}
	return fn(ctx, bus.Object(owner, path))
}

func (p *platform) DNS() ([]netip.Addr, error) {
	var value dbus.Variant
	err := p.withLink(func(ctx context.Context, link dbus.BusObject) error {
		return link.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, linkAPI, "DNS").Store(&value)
	})
	if err != nil {
		return nil, err
	}
	var rows []linkServer
	if err := value.Store(&rows); err != nil {
		return nil, err
	}
	servers := make([]netip.Addr, 0, len(rows))
	for _, r := range rows {
		a, ok := netip.AddrFromSlice(r.IP)
		if !ok {
			return nil, errors.New("tunx: invalid resolved DNS address")
		}
		servers = append(servers, a)
	}
	return servers, nil
}

func (p *platform) SetDNS(servers []netip.Addr) error {
	rows := make([]linkServer, 0, len(servers))
	for _, a := range servers {
		var family int32 = unix.AF_INET
		if a.Is6() {
			family = unix.AF_INET6
		}
		rows = append(rows, linkServer{Family: family, IP: a.AsSlice()})
	}
	return p.withLink(func(ctx context.Context, link dbus.BusObject) error {
		return link.CallWithContext(ctx, linkAPI+".SetDNS", 0, rows).Err
	})
}
