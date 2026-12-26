//go:build linux

package rtnl

import (
	"context"
	"errors"
	"fmt"
	"github.com/djylb/tunx"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx/internal/testkit"
)

// TestAttr: an rtattr is its 4-byte header and value, padded to 4 bytes;
// attributes follow each other.
func TestAttr(t *testing.T) {
	b := attr(nil, 3, []byte{1, 2, 3})
	if len(b) != 8 || ne.Uint16(b[0:2]) != 7 || ne.Uint16(b[2:4]) != 3 || !slices.Equal(b[4:], []byte{1, 2, 3, 0}) {
		t.Fatalf("attr %x", b)
	}
	b = attrU32(b, 4, 0x01020304)
	if len(b) != 16 || ne.Uint16(b[8:10]) != 8 || ne.Uint16(b[10:12]) != 4 || ne.Uint32(b[12:16]) != 0x01020304 {
		t.Fatalf("attrU32 %x", b)
	}
	if family(netip.MustParseAddr("10.0.0.1")) != unix.AF_INET || family(netip.MustParseAddr("fd00::1")) != unix.AF_INET6 {
		t.Fatal("family")
	}
}

// TestFlagFiles: SysctlOn is a file reading 1; ReadInt an integer file.
func TestFlagFiles(t *testing.T) {
	dir := t.TempDir()
	w := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if !SysctlOn(w("on", "1\n")) || SysctlOn(w("off", "0\n")) || SysctlOn(w("two", "2")) || SysctlOn(filepath.Join(dir, "none")) {
		t.Fatal("SysctlOn")
	}
	if n, err := ReadInt(w("n", " 1500\n")); err != nil || n != 1500 {
		t.Fatalf("ReadInt %d %v", n, err)
	}
	if _, err := ReadInt(w("x", "x")); err == nil {
		t.Fatal("ReadInt of text")
	}
}

func TestInterfaceSysctlScope(t *testing.T) {
	testkit.InNetns(t, func() error {
		for _, args := range [][3]string{
			{"ipv4", "../all", "forwarding"}, {"ipv6", "default", "forwarding"},
			{"ipv4", "all", "forwarding"}, {"ipv6", "test", "../forwarding"},
			{"../ipv6", "test", "forwarding"},
		} {
			if err := SetIfSysctl(args[0], args[1], args[2], ""); !errors.Is(err, os.ErrInvalid) {
				t.Errorf("invalid path components %q returned %v", args, err)
			}
		}
		return nil
	})
}

// newTAP creates a TAP of the calling thread's namespace, held open (so
// it has carrier) until the returned file is closed.
func newTAP(name string) (*os.File, *net.Interface, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err == nil {
		ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "tap")
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, ifi, nil
}

// source is the local address the kernel picks for a UDP flow to dst (no
// packet is sent); mark sets SO_MARK on the socket.
func source(dst string, mark int) (netip.Addr, error) {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if mark != 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	c, err := d.DialContext(context.Background(), "udp", net.JoinHostPort(dst, "9"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = c.Close() }()
	return netip.MustParseAddrPort(c.LocalAddr().String()).Addr(), nil
}

// TestLinkAndAddrsInNetns: on an interface of the program's own the link
// setters take effect, IfConfig sets exactly the given addresses and
// routes (later Sets add and remove only the difference), and a macvlan
// sub-interface is created on a parent and deleted.
func TestLinkAndAddrsInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		f, ifi, err := newTAP("t-rt0")
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		mac := net.HardwareAddr{0xfe, 1, 2, 3, 4, 5}
		if err := errors.Join(SetMAC(ifi.Index, mac), SetMTU(ifi.Index, 1400), LinkUp(ifi.Index)); err != nil {
			return err
		}
		if ifi, err = net.InterfaceByName("t-rt0"); err != nil {
			return err
		}
		if ifi.MTU != 1400 || ifi.HardwareAddr.String() != mac.String() || ifi.Flags&net.FlagUp == 0 {
			return errors.New("link setters: " + ifi.HardwareAddr.String())
		}
		// (DefaultRouteIf reads /proc/net/route, the process's namespace,
		// not this thread's: not checked here.)
		bridge, bridgeErr := IsBridge("t-rt0")
		master, masterErr := Master("t-rt0")
		if err := errors.Join(bridgeErr, masterErr); err != nil {
			return err
		}
		if bridge || master != "" || Wireless("t-rt0") {
			return errors.New("sysfs readers on a plain TAP")
		}
		c := IfConfig{Index: ifi.Index}
		if err := c.Bind(); err != nil {
			return err
		}
		defer c.Close()
		a4, a6 := netip.MustParsePrefix("10.9.0.1/24"), netip.MustParsePrefix("fd09::1/64")
		if _, err := c.Set(1, []netip.Prefix{a4, a6}, tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")})); err != nil {
			return err
		}
		as, _ := ifi.Addrs()
		var got []string
		for _, a := range as {
			got = append(got, a.String())
		}
		if !slices.Contains(got, "10.9.0.1/24") || !slices.Contains(got, "fd09::1/64") {
			return errors.New("addresses: " + strings.Join(got, ", "))
		}
		// The IPv6 address is added without duplicate address detection,
		// so it is never tentative: a source at once after Set.
		if out, err := exec.Command("ip", "-6", "-o", "addr", "show", "dev", "t-rt0", "to", a6.String()).CombinedOutput(); err != nil ||
			!strings.Contains(string(out), " nodad") || strings.Contains(string(out), "tentative") {
			return fmt.Errorf("fd09::1 flags (%w): %s", err, out)
		}
		if src, err := source("10.10.1.1", 0); err != nil || src != a4.Addr() {
			return errors.New("route 10.10/16 not via the interface")
		}
		// A second Set keeps a4, drops a6 and the route.
		if _, err := c.Set(2, []netip.Prefix{a4}, nil); err != nil {
			return err
		}
		if _, err := source("10.10.1.1", 0); err == nil {
			return errors.New("route 10.10/16 left after Set without it")
		}
		as, _ = ifi.Addrs()
		for _, a := range as {
			if a.String() == "fd09::1/64" {
				return errors.New("fd09::1 left after Set without it")
			}
		}
		// A route of a prefix the main table already has elsewhere is an
		// error, never replaced.
		if _, err := c.Set(3, []netip.Prefix{a4}, tunx.DirectRoutes([]netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})); err == nil {
			return errors.New("a route over the address's link route was accepted")
		}
		if _, err := AddMacvlan("t-mv0", "tunx:test", ifi.Index, net.HardwareAddr{0xfe, 9, 8, 7, 6, 5}, 1400); err != nil {
			return err
		}
		mv, err := net.InterfaceByName("t-mv0")
		if err != nil || mv.HardwareAddr.String() != "fe:09:08:07:06:05" {
			return errors.New("macvlan not created with its MAC")
		}
		if err := DelLink(mv.Index); err != nil {
			return err
		}
		if _, err := net.InterfaceByName("t-mv0"); err == nil {
			return errors.New("macvlan left after DelLink")
		}
		return nil
	})
}

func withRouterInterface(t *testing.T, name string, f func(*net.Interface) error) {
	t.Helper()
	testkit.InNetns(t, func() error {
		dev, ifi, err := newTAP(name)
		if err != nil {
			return err
		}
		defer func() { _ = dev.Close() }()
		if err := LinkUp(ifi.Index); err != nil {
			return err
		}
		c := IfConfig{Index: ifi.Index}
		if err := c.Bind(); err != nil {
			return err
		}
		defer c.Close()
		if _, err := c.Set(4, []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")}, nil); err != nil {
			return err
		}
		return f(ifi)
	})
}

// TestRouterInNetns: the routing policy sends unmarked flows of the via
// ranges out the interface, while marked sockets keep the main table,
// also with bits outside the mask set by other software; a mark that
// differs under the mask is not the program's; Close removes the table's
// routes and the rules.
func TestRouterInNetns(t *testing.T) {
	withRouterInterface(t, "t-rt1", func(ifi *net.Interface) error {
		const table, mark, mask = 100, 0x77, 0xff
		r, err := OpenRouter("t-rt1", testConfig(table, table+1, mark, mask), NewRules())
		if err != nil {
			return err
		}
		if _, err := r.Set(5, []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, nil, netip.Addr{}, netip.Addr{}); err != nil {
			_ = r.Close()
			return err
		}
		if src, err := source("10.20.1.1", 0); err != nil || src != netip.MustParseAddr("10.9.0.1") {
			_ = r.Close()
			return errors.New("unmarked flow not routed into the interface")
		}
		for _, m := range []int{mark, 0x5500 | mark} {
			if _, err := source("10.20.1.1", m); err == nil {
				_ = r.Close()
				return fmt.Errorf("flow marked %#x took the policy's route", m)
			}
		}
		if src, err := source("10.20.1.1", 0x78); err != nil || src != netip.MustParseAddr("10.9.0.1") {
			_ = r.Close()
			return errors.New("a foreign mark (different under the mask) kept the host's routes")
		}
		_ = r.Close()
		if _, err := source("10.20.1.1", 0); err == nil {
			return errors.New("policy left after Close")
		}
		return nil
	})
}

func TestUnboundIfConfig(t *testing.T) {
	var c IfConfig
	if _, err := c.Set(1, nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unbound Set: %v", err)
	}
}

func TestDefaultRouteReadError(t *testing.T) {
	fault := errors.New("route read failed")
	if _, err := defaultRouteIf(iotest.ErrReader(fault)); !errors.Is(err, fault) {
		t.Fatal(err)
	}
}
