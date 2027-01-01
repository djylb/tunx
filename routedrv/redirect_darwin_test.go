package routedrv

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
	"github.com/djylb/tunx/tundrv"
)

func TestRedirectRules(t *testing.T) {
	entry := func(source, to, listener string) tunx.Steering {
		return tunx.Steering{Interface: "bridge9", Source: netip.MustParsePrefix(source), Redirects: []tunx.Redirect{{To: netip.MustParseAddrPort(to), Listener: netip.MustParseAddrPort(listener)}}}
	}
	four := entry("192.0.2.0/24", "192.0.2.1:53", "192.0.2.1:5354")
	six := entry("::/0", "[2001:db8::1]:53", "[2001:db8::1]:5354")
	local := entry("fe80::/64", "[fe80::1]:53", "[fe80::1]:5354")
	// Each tunnel names the redirections of the interface.
	f := firewall{steer: map[uint64]steerList{8: {"utun8", []tunx.Steering{four}}, 9: {"utun9", []tunx.Steering{four, six, local}}}}
	want := "rdr on bridge9 inet proto { tcp udp } from 192.0.2.0/24 to 192.0.2.1 port = 53 -> 192.0.2.1 port 5354\n" +
		"rdr on bridge9 inet6 proto { tcp udp } from ::/0 to 2001:db8::1 port = 53 -> 2001:db8::1 port 5354\n" +
		"rdr on bridge9 inet6 proto { tcp udp } from fe80::/64 to fe80::1 port = 53 -> fe80::1 port 5354\n"
	text := f.redirectText()
	if text != want {
		t.Fatal(text)
	}
	cmd := exec.CommandContext(t.Context(), "/sbin/pfctl", "-n", "-N", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	for _, bad := range []tunx.Steering{
		entry("192.0.2.0/24", "[2001:db8::1]:53", "192.0.2.1:5354"), entry("192.0.2.0/24", "192.0.2.1:53", "127.0.0.1:5354"),
		entry("192.0.2.0/24", "192.0.2.1:53", "192.0.2.1:0"), entry("::/0", "[fe80::1%en9]:53", "[2001:db8::1]:5354"),
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad.Redirects)
		}
	}
}

func TestRedirectHook(t *testing.T) {
	for list, want := range map[string]bool{
		"": false,
		"nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n":                            false,
		"nat-anchor \"com.apple/*\" all\nrdr-anchor \"tunx/*\" all\nrdr-anchor \"com.apple/*\" all\n": true,
		"nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\nrdr-anchor \"tunx/*\" all\n": false,
		"nat-anchor \"com.apple/*\" all\nrdr-anchor \"tunx/*\"\nrdr pass on en9 all -> 192.0.2.1\n":   true,
	} {
		if hasRedirectHook(list) != want {
			t.Errorf("%q: want %v", list, want)
		}
	}
}

// A query to an address of the host reaches the other listener and is answered
// from the address that was asked. Without the redirection the port has its
// own listener again, at once. The redirections of the host stay.
func TestNativeRedirect(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev := openCIDevice(t)
	_, router, _ := openCIPolicy(t, dev.(interface{ Name() string }).Name(), ciPolicy())
	from, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = from.Close() })
	wait := addressNotifications(t)
	own := []netip.Prefix{netip.MustParsePrefix("198.18.93.1/24"), netip.MustParsePrefix("2001:db8:93::1/64")}
	for {
		a, e := from.(tunx.Configurable).Configure(1, own, nil)
		if e == nil {
			break
		}
		if a.V4 != 1 {
			t.Fatal(e)
		}
		wait()
	}
	name := from.(interface{ Name() string }).Name()
	// PF sees link-local addresses as on the wire, without their interface.
	if link, e := net.InterfaceByName(name); e != nil {
		t.Fatal(e)
	} else if addrs, e := link.Addrs(); e != nil {
		t.Fatal(e)
	} else {
		for _, a := range addrs {
			if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().IsLinkLocalUnicast() {
				own = append(own, p)
			}
		}
	}
	if len(own) != 3 {
		t.Logf("no link-local address: %v", own)
	}
	listen := func(ip netip.Addr, answer string) netip.AddrPort {
		if ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(name)
		}
		c, e := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = c.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				_, peer, e := c.ReadFromUDPAddrPort(buf)
				if e != nil {
					return
				}
				_, _ = c.WriteToUDPAddrPort([]byte(answer), peer)
			}
		}()
		ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
		return netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port())
	}
	before, err := pf("-s", "nat")
	if err != nil {
		t.Fatal(err)
	}
	var list []tunx.Steering
	var asked []netip.AddrPort
	for _, p := range own {
		to, listener := listen(p.Addr(), "host"), listen(p.Addr(), "other")
		asked = append(asked, to)
		list = append(list, tunx.Steering{Interface: name, Source: p.Masked(), Redirects: []tunx.Redirect{{To: to, Listener: listener}}})
	}
	replies := make(chan []byte, 16)
	go func() {
		for {
			buf := make([]byte, 2048)
			n, e := from.Read(buf)
			if e != nil {
				return
			}
			replies <- buf[:n]
		}
	}()
	source := uint16(50000)
	ask := func(want string) {
		t.Helper()
		for _, to := range asked {
			source++ // another query, as of a resolver
			src := to.Addr().Next()
			udp := make([]byte, 12)
			binary.BigEndian.PutUint16(udp, source)
			binary.BigEndian.PutUint16(udp[2:], to.Port())
			binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
			packet := pkt.IPv4Packet
			if src.Is6() {
				packet = pkt.IPv6Packet
			}
			// Resolvers send one. Without it, macOS gives a packet that it
			// rewrites a wrong one and then drops it. The prefix of mapped
			// IPv4 addresses does not change the sum.
			binary.BigEndian.PutUint16(udp[6:], pkt.Checksum(udp, pkt.Pseudo6(src, to.Addr(), 17, len(udp))))
			if _, e := from.Write(packet(src, to.Addr(), 17, udp)); e != nil {
				t.Fatal(e)
			}
			timeout := time.After(5 * time.Second)
			for done := false; !done; {
				select {
				case b := <-replies:
					h, ok := pkt.ParseIP(b)
					if done = ok && h.Dst == src && h.DstPort == source; done && (h.Src != to.Addr() || binary.BigEndian.Uint16(b[len(packet(src, src, 17, nil)):]) != to.Port() || !strings.HasSuffix(string(b), want)) {
						t.Fatalf("%v answered %q, want %q from %v", h.Src, b, want, to)
					}
				case <-timeout:
					t.Fatalf("no answer from %v", to)
				}
			}
		}
	}
	steer := func(list []tunx.Steering) {
		t.Helper()
		if e := router.(tunx.SteerRouter).Steer(list); e != nil {
			t.Fatal(e)
		}
	}
	ask("host")
	steer(list)
	ask("other")
	after, err := pf("-s", "nat")
	if err != nil || !hasRedirectHook(after) || strings.Replace(after, "rdr-anchor \"tunx/*\" all\n", "", 1) != strings.Replace(before, "rdr-anchor \"tunx/*\" all\n", "", 1) {
		t.Fatalf("%v\n%s\nbefore\n%s", err, after, before)
	}
	// A reload of the host's rules takes the hook away.
	if _, err = pf("-f", "/etc/pf.conf"); err != nil {
		t.Fatal(err)
	}
	steer(list)
	ask("other")
	steer(nil)
	ask("host")
}
