package l2drv

import (
	"bytes"
	"net"

	"github.com/djylb/tunx"
)

// Open only the explicitly selected LAN. An automatic attachment may
// supply one named interface. Two distinct names make the choice ambiguous.
func (c Config) proxyLAN() string {
	switch c.Kind {
	case tunx.AttachBridge:
		return c.Bridge
	case tunx.AttachMACVLAN:
		return c.Parent
	default:
		if c.Bridge == "" {
			return c.Parent
		}
		if c.Parent == "" || c.Parent == c.Bridge {
			return c.Bridge
		}
		return ""
	}
}

// sameLAN compares a driver-held identity with a fresh lookup by name.
func sameLAN(a, b *net.Interface) bool {
	return a.Index == b.Index && a.Name == b.Name && bytes.Equal(a.HardwareAddr, b.HardwareAddr)
}

func ethernetLAN(ifi *net.Interface) bool {
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 &&
		len(ifi.HardwareAddr) == 6 && ifi.Flags&net.FlagBroadcast != 0
}
