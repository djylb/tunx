//go:build linux

package l2drv

import (
	"crypto/rand"
	"errors"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

func filtering(name string) (bool, error) {
	n, err := rtnl.ReadInt("/sys/class/net/" + name + "/bridge/vlan_filtering")
	return n != 0, err
}

// VLAN selects an access port on a filtering bridge. Otherwise the
// kernel handles tags on a VLAN child of the selected interface.
func (b *bridge) VLAN(id int64) (tunx.Attacher, error) {
	name, err := b.name()
	if err != nil {
		return nil, err
	}
	enabled, err := filtering(name)
	if err != nil {
		return nil, err
	}
	if enabled {
		b.vid = uint16(id)
		return b, nil
	}
	return vlanAttachment(b.c, name, uint16(id))
}

func (m *macvlan) VLAN(id int64) (tunx.Attacher, error) {
	return vlanAttachment(m.c, m.c.Parent, uint16(id))
}

// A filtering bridge need not have a local address in this VLAN.
func (b *bridge) LANInterface() string {
	if b.vid == 0 {
		return b.c.Bridge
	}
	parent, err := net.InterfaceByName(b.c.Bridge)
	if err != nil {
		return ""
	}
	child, err := rtnl.VLANLink(parent.Index, b.vid)
	if err != nil || child == nil {
		return ""
	}
	return child.Name
}

type vlanPort struct {
	c     Config
	link  *net.Interface
	raw   *rawPort
	owned bool
	once  sync.Once
}

func vlanAttachment(c Config, name string, vid uint16) (tunx.Attacher, error) {
	parent, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	link, err := rtnl.VLANLink(parent.Index, vid)
	if err != nil {
		return nil, err
	}
	p := &vlanPort{c: c, link: link, owned: link == nil}
	if p.owned {
		p.link, err = rtnl.AddVLAN(c.Prefix+"v"+strings.ToLower(rand.Text()[:8]), parent.Index, vid)
		if err != nil {
			return nil, err
		}
		if err = rtnl.SetIfSysctl("ipv6", p.link.Name, "disable_ipv6", "1"); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = p.Close()
			return nil, err
		}
		if err = rtnl.LinkUp(p.link.Index); err != nil {
			_ = p.Close()
			return nil, err
		}
	}
	return p, nil
}

func (p *vlanPort) OpenHostOutput() (tunx.HostOutput, error) {
	return openHostOutput(p.c, p.c.Kind, p.link.Name)
}

func (p *vlanPort) LANInterface() string { return p.link.Name }
func (p *vlanPort) Kind() tunx.Attach    { return tunx.AttachBridge }
func (p *vlanPort) Detect() error        { return nil }
func (p *vlanPort) MTU() (int, error)    { return p.link.MTU, nil }
func (p *vlanPort) Shared() bool         { return true }
func (p *vlanPort) Open(net.HardwareAddr) (tunx.Device, error) {
	var err error
	p.raw, err = newRawPort(p.link, vlanLANPort)
	if err != nil {
		return nil, err
	}
	return p.raw, nil
}
func (p *vlanPort) Close() error {
	var err error
	p.once.Do(func() {
		if p.raw != nil {
			err = p.raw.Close()
		}
		if p.owned {
			err = errors.Join(err, rtnl.DelLink(p.link.Index))
		}
	})
	return err
}
