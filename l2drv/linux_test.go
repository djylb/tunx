//go:build linux

package l2drv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
	"github.com/djylb/tunx/internal/testkit"
	"github.com/djylb/tunx/pkt"
)

// TestConfigAndMAC: the attachments follow Config.Kind (auto and "" both,
// bridge first); random MACs are unicast, locally administered, fe-led.
func TestConfigAndMAC(t *testing.T) {
	kinds := func(c Config) (out []tunx.Attach) {
		for _, a := range attachers(c) {
			out = append(out, a.Kind())
		}
		return out
	}
	if k := kinds(Config{}); len(k) != 2 || k[0] != tunx.AttachBridge || k[1] != tunx.AttachMACVLAN {
		t.Fatalf("default %v", k)
	}
	if k := kinds(Config{Kind: "auto"}); len(k) != 2 {
		t.Fatalf("auto %v", k)
	}
	if k := kinds(Config{Kind: tunx.AttachMACVLAN}); len(k) != 1 || k[0] != tunx.AttachMACVLAN {
		t.Fatalf("macvlan %v", k)
	}
	seen := map[string]bool{}
	var input [16 * 6]byte
	for i := range input {
		input[i] = byte(i)
	}
	rng := bytes.NewReader(input[:])
	for range 16 {
		m, err := tunx.RandomMAC(rng)
		if err != nil {
			t.Fatal(err)
		}
		if len(m) != 6 || m[0] != 0xfe || m[0]&1 != 0 || m[0]&2 == 0 {
			t.Fatalf("mac %s", m)
		}
		seen[m.String()] = true
	}
	if len(seen) < 2 {
		t.Fatal("random MACs repeat")
	}
}

// TestDetectWithoutCap: without CAP_NET_ADMIN nothing L2 is offered and
// the reason says what to do.
func TestDetectWithoutCap(t *testing.T) {
	if rtnl.HasCap(rtnl.CapNetAdmin) {
		t.Skip("has CAP_NET_ADMIN")
	}
	d, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	c := d.Detect()
	if c.TAP || len(c.Attach) != 0 || len(c.WhyTAP) != 1 || c.TUN {
		t.Fatalf("%+v", c)
	}
}

// readUntil reads frames from r until match accepts one (others, such as
// the kernel's own IPv6 traffic, are skipped) or the deadline passes.
func readUntil(f *os.File, r func([]byte) (int, error), match func([]byte) bool) error {
	_ = f.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = f.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 2048)
	for {
		n, err := r(buf)
		if err != nil {
			return err
		}
		if match(buf[:n]) {
			return nil
		}
	}
}

// TestTAPUplinkMacvlanInNetns: the access TAP has the asked name prefix,
// MAC and MTU and is up; the uplink port of the interface holding a pool
// on link reads ARP (not other traffic) arriving there and its frames go
// out of the interface; a macvlan attachment creates a sub-interface with
// the access MAC on the parent, removed when its port closes.
func TestTAPUplinkMacvlanInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		mac := net.HardwareAddr{0xfe, 0, 0, 0, 0x77, 1}
		dev, err := openTAP(tunx.TapConfig{Name: "t-a%d", MTU: 1400, MAC: mac})
		if err != nil {
			return err
		}
		tp := dev.(*tap)
		defer func() { _ = tp.Close() }()
		ifi, err := net.InterfaceByName(tp.Name())
		switch {
		case err != nil:
			return err
		case !strings.HasPrefix(ifi.Name, "t-a") || ifi.MTU != 1400 || ifi.HardwareAddr.String() != mac.String() || ifi.Flags&net.FlagUp == 0:
			return fmt.Errorf("tap %s mtu %d mac %s flags %v", ifi.Name, ifi.MTU, ifi.HardwareAddr, ifi.Flags)
		case dev.Layer() != tunx.L2 || dev.MTU() != 1400:
			return errors.New("tap device layer or mtu")
		}
		for _, mtu := range []int{1280, 1400} {
			if err := tp.SetMTU(mtu); err != nil {
				return err
			}
			if got := tp.MTU(); got != mtu {
				return fmt.Errorf("updated TAP MTU %d, expected %d", got, mtu)
			}
		}
		_ = rtnl.SetIfSysctl("ipv6", ifi.Name, "disable_ipv6", "1")
		if _, err := tp.Configure(1, []netip.Prefix{netip.MustParsePrefix("192.168.77.1/24")}, nil); err != nil {
			return err
		}
		if _, err := openTAP(tunx.TapConfig{Name: "t-x0", MTU: 1400}); err == nil {
			return errors.New("a TAP without a MAC opened")
		}

		up, err := openUplink(Config{Parent: ifi.Name}, netip.MustParsePrefix("192.168.77.128/25"))
		if err != nil {
			return err
		}
		rp := up.(*proxyPort)
		defer func() { _ = rp.Close() }()
		if rp.Name() != ifi.Name {
			return fmt.Errorf("uplink on %s, want %s", rp.Name(), ifi.Name)
		}
		if _, err := openUplink(Config{Parent: ifi.Name}, netip.MustParsePrefix("10.1.0.0/24")); err == nil {
			return errors.New("uplink for a pool no interface has on link")
		}
		peer := pkt.MAC{2, 0, 0, 0, 0, 9}
		udp := pkt.UDP4Frame(pkt.BroadcastMAC, peer, netip.MustParseAddr("192.168.77.9"), netip.MustParseAddr("192.168.77.255"), 9, 9, []byte("x"))
		arp := pkt.EthFrame(pkt.BroadcastMAC, peer, pkt.EtherARP, pkt.ARPPacket(1, peer, netip.MustParseAddr("192.168.77.9"), pkt.MAC{}, netip.MustParseAddr("192.168.77.130")))
		for _, fr := range [][]byte{udp, arp, arp} {
			if _, err := tp.Write(fr); err != nil {
				return err
			}
		}
		// The only frames arriving on the interface are the two written:
		// the first one the port reads is the ARP request (the filter
		// passes ARP and NS only).
		_ = rp.f.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		if n, readErr := rp.Read(buf[:len(arp)-1]); n != 0 || !errors.Is(readErr, io.ErrShortBuffer) {
			return fmt.Errorf("short raw read %d: %w", n, readErr)
		}
		n, err := rp.Read(buf)
		if err != nil {
			return fmt.Errorf("uplink read: %w", err)
		}
		if !bytes.Equal(buf[:n], arp) {
			return fmt.Errorf("uplink read %x, want the ARP request", buf[:n])
		}
		_ = rp.f.SetReadDeadline(time.Time{})
		reply := pkt.EthFrame(peer, pkt.MAC(ifi.HardwareAddr), pkt.EtherARP, pkt.ARPPacket(2, pkt.MAC(ifi.HardwareAddr), netip.MustParseAddr("192.168.77.130"), peer, netip.MustParseAddr("192.168.77.9")))
		if _, err := rp.Write(reply); err != nil {
			return err
		}
		if err := readUntil(tp.f, tp.Read, func(b []byte) bool { return bytes.Equal(b, reply) }); err != nil {
			return fmt.Errorf("uplink frame not out of the interface: %w", err)
		}

		m := &macvlan{c: Config{Prefix: "t-", Parent: ifi.Name}}
		if m.Kind() != tunx.AttachMACVLAN || m.Shared() {
			return errors.New("macvlan kind")
		}
		if err := m.Detect(); err != nil {
			return fmt.Errorf("macvlan detect: %w", err)
		}
		mtu, err := m.MTU()
		if err != nil {
			return fmt.Errorf("macvlan mtu: %w", err)
		}
		if mtu != 1400 {
			return fmt.Errorf("macvlan mtu %d", mtu)
		}
		amac := net.HardwareAddr{0xfe, 0, 0, 0, 0x77, 2}
		port, err := m.Open(amac)
		if err != nil {
			return err
		}
		name := port.(*rawPort).Name()
		sub, err := net.InterfaceByName(name)
		if err != nil {
			_ = port.Close()
			return fmt.Errorf("macvlan %s: %w", name, err)
		}
		if sub.HardwareAddr.String() != amac.String() || port.MAC().String() != amac.String() {
			_ = port.Close()
			return fmt.Errorf("macvlan %s: mac %s, port %s", name, sub.HardwareAddr, port.MAC())
		}
		if err := m.Close(); err != nil {
			return err
		}
		if _, err := net.InterfaceByName(name); err == nil {
			return errors.New("macvlan sub-interface left after Close")
		}
		return nil
	})
}

func TestSweepMacvlanTagsInNetns(t *testing.T) {
	if _, err := New(Config{Prefix: "1234567"}); err == nil {
		t.Fatal("accepted oversized prefix")
	}
	testkit.InNetns(t, func() error {
		p, err := newTAP("parent", net.HardwareAddr{2, 0, 0, 0, 0, 1}, 1500)
		if err != nil {
			return err
		}
		defer func() { _ = p.Close() }()
		d, err := New(Config{Prefix: "123456"})
		if err != nil {
			return err
		}
		for i, link := range []struct{ name, alias string }{{"renamed", macvlanAlias(d.c)}, {"123456mforeign", "someone-else"}} {
			if _, err := rtnl.AddMacvlan(link.name, link.alias, p.Index(), net.HardwareAddr{2, 0, 0, 0, 1, byte(i)}, 1500); err != nil {
				return err
			}
		}
		if err := d.SweepMacvlans(); err != nil {
			return err
		}
		if _, err := net.InterfaceByName("renamed"); err == nil {
			return errors.New("tagged link survived")
		}
		_, err = net.InterfaceByName("123456mforeign")
		return err
	})
}
