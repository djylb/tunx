package routedrv

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
	"github.com/djylb/tunx/tundrv"
)

// Packets that arrive on one interface leave through the tunnel without
// forwarding of the host. The last packet of each round marks its end.
func TestNativeSteering(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	dev := openCIDevice(t)
	name := dev.(interface{ Name() string }).Name()
	_, router, _ := openCIPolicy(t, name, ciPolicy())
	from, err := new(tundrv.Driver).OpenTUN(tunx.TunConfig{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = from.Close() })
	wait := addressNotifications(t)
	own := []netip.Prefix{netip.MustParsePrefix("198.18.92.1/24"), netip.MustParsePrefix("2001:db8:92::1/64")}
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
	ingress := from.(interface{ Name() string }).Name()
	var list []tunx.Steering
	type step struct {
		src, dst netip.Addr
		port     uint16
		arrives  bool
	}
	var steps []step
	for i, f := range []struct{ src, gateway, steered, dropped, excluded string }{
		{"198.18.92.9", "198.18.91.2", "198.18.90.0/26", "198.18.90.0/28", "198.18.90.32/28"},
		{"2001:db8:92::9", "2001:db8:91::2", "2001:db8:90::/120", "2001:db8:90::/124", "2001:db8:90::20/124"},
	} {
		src, steered := netip.MustParseAddr(f.src), netip.MustParsePrefix(f.steered)
		dropped, excluded := netip.MustParsePrefix(f.dropped), netip.MustParsePrefix(f.excluded)
		list = append(list,
			tunx.Steering{Interface: ingress, Source: own[i].Masked(), Destinations: []netip.Prefix{steered}, Exclude: []netip.Prefix{excluded}, Gateway: netip.MustParseAddr(f.gateway)},
			tunx.Steering{Interface: ingress, Source: own[i].Masked(), Destinations: []netip.Prefix{dropped}, Retain: true})
		inside := dropped.Addr()
		for range 20 {
			inside = inside.Next()
		}
		port := uint16(40000 + 10*i)
		steps = append(steps, step{src, dropped.Addr().Next(), port, false}, step{src, inside, port + 1, true})
	}
	if err = router.(tunx.SteerRouter).Steer(list); err != nil {
		t.Fatal(err)
	}
	arrived := make(chan uint16, 16)
	go func() {
		defer close(arrived)
		buf := make([]byte, 2048)
		for {
			n, e := dev.Read(buf)
			if e != nil {
				return
			}
			if h, ok := pkt.ParseIP(buf[:n]); ok && (own[0].Contains(h.Src) || own[1].Contains(h.Src)) {
				select {
				case arrived <- h.DstPort:
				default:
				}
			}
		}
	}()
	for _, s := range steps {
		udp := make([]byte, 12)
		binary.BigEndian.PutUint16(udp, 50000)
		binary.BigEndian.PutUint16(udp[2:], s.port)
		binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
		packet := pkt.IPv4Packet
		if s.src.Is6() {
			packet = pkt.IPv6Packet
			binary.BigEndian.PutUint16(udp[6:], pkt.Checksum(udp, pkt.Pseudo6(s.src, s.dst, 17, len(udp))))
		}
		if _, err = from.Write(packet(s.src, s.dst, 17, udp)); err != nil {
			t.Fatal(err)
		}
		if !s.arrives {
			continue
		}
		select {
		case port := <-arrived:
			if port != s.port {
				t.Fatalf("port %d arrived, want %d", port, s.port)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no packet for %s", s.dst)
		}
	}
}
