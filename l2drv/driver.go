// Package l2drv opens Linux TAP devices, attaches frame ports to an existing
// bridge or macvlan parent, and observes neighbor traffic on Ethernet links.
//
// TAP devices need /dev/net/tun and CAP_NET_ADMIN, raw Ethernet ports also
// CAP_NET_RAW. A bridge attachment is one TAP for all MAC addresses, a
// macvlan attachment an interface for each.
package l2drv

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/djylb/tunx"
)

// Config selects the interfaces used for layer 2 attachments.
type Config struct {
	// Prefix starts every created interface name. It has at most six bytes.
	// Reserve it for one instance if that calls SweepMacvlans.
	Prefix string
	// Kind restricts the LAN attachment: "" or "auto" both (bridge
	// preferred), else only that one.
	Kind tunx.Attach
	// Parent is the macvlan parent ("": the default route's interface).
	Parent string
	// Bridge is the bridge to join ("": br-lan, or the bridge of the
	// default route's interface).
	Bridge string
}

// Driver is the L2 driver.
type Driver struct {
	c  Config
	at []tunx.Attacher
}

var _ tunx.Driver = (*Driver)(nil)

// New returns the driver for c.
func New(c Config) (*Driver, error) {
	if len(c.Prefix) > 6 || strings.ContainsAny(c.Prefix, "/:%\x00 \t\n") {
		return nil, errors.New("tunx: invalid interface prefix (maximum six bytes)")
	}
	d := &Driver{c: c}
	d.at = attachers(c)
	return d, nil
}

// Name is "l2".
func (*Driver) Name() string { return "l2" }

func wants(c Config, k tunx.Attach) bool { return c.Kind == "" || c.Kind == "auto" || c.Kind == k }

// Attachers tries a named bridge before macvlan in automatic mode.
// An explicit attachment kind applies to named LANs too.
func (d *Driver) Attachers(iface string) []tunx.Attacher {
	if iface == "" {
		return d.at
	}
	c := d.c
	c.Parent, c.Bridge = iface, iface
	if wants(c, tunx.AttachBridge) && wants(c, tunx.AttachMACVLAN) {
		c.Kind = tunx.AttachBridge
		bridge := attachers(c)
		c.Kind = tunx.AttachMACVLAN
		return append(bridge, attachers(c)...)
	}
	return attachers(c)
}

// Detect reports the TAP and the working attachments.
func (d *Driver) Detect() tunx.Caps { return detect(d) }

// OpenTAP opens the TAP device.
func (d *Driver) OpenTAP(c tunx.TapConfig) (tunx.Device, error) { return openTAP(c) }

// ProxyInterface is the explicitly configured LAN which OpenUplink verifies.
func (d *Driver) ProxyInterface() string { return d.c.proxyLAN() }

// OpenUplink opens the raw port of the interface whose on-link prefix
// holds pool.
func (d *Driver) OpenUplink(pool netip.Prefix, iface string) (tunx.Uplink, error) {
	c := d.c
	if iface != "" {
		c.Parent, c.Bridge = iface, iface
	}
	return openUplink(c, pool)
}

// SweepMacvlans removes macvlan interfaces tagged with this driver's prefix in
// the calling namespace. Call it during recovery, with exclusive use of the
// prefix and before opening attachments. Interface names need not be stable.
func (d *Driver) SweepMacvlans() error { return sweepMacvlans(d.c) }
