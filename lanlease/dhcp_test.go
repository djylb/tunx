package lanlease

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/tunx/internal/testkit"
	"github.com/djylb/tunx/pkt"
)

var (
	dhcpHostMAC   = pkt.MAC{2, 0, 0, 0, 0, 0x0a}
	dhcpServerMAC = pkt.MAC{2, 0, 0, 0, 0, 0x0b}
	dhcpServerIP  = netip.MustParseAddr("192.0.2.1")
	dhcpRouterIP  = netip.MustParseAddr("192.0.2.254")
	dhcpDNS       = netip.MustParseAddr("192.0.2.53")
	dhcpAddress   = netip.MustParseAddr("192.0.2.77")
)

type dhcpFixture struct {
	client *DHCPClient
	frames [][]byte
	leases []*Lease
	now    time.Time
	up     bool
}

func newDHCPFixture(trusted bool) *dhcpFixture {
	f := &dhcpFixture{now: at(5000), up: true}
	cfg := f.config()
	if trusted {
		cfg.TrustedIP, cfg.TrustedMAC = dhcpServerIP, dhcpServerMAC
	}
	f.client = NewDHCP(cfg)
	f.client.Advance(f.now)
	return f
}

func (f *dhcpFixture) config() DHCPConfig {
	var xid uint32
	return DHCPConfig{
		MAC: dhcpHostMAC,
		NextXID: func() uint32 {
			xid++
			return xid
		},
		OnSend:  func(b []byte) bool { f.frames = append(f.frames, b); return f.up },
		OnLease: func(l *Lease) { f.leases = append(f.leases, l) },
	}
}

func dhcpFrame(t *testing.T, b []byte) pkt.Frame {
	t.Helper()
	f, ok := pkt.ParseFrame(b)
	if !ok {
		t.Fatalf("invalid frame %x", b)
	}
	return f
}

func (f *dhcpFixture) next(t *testing.T, typ byte, dstMAC pkt.MAC, src, dst netip.Addr) []byte {
	t.Helper()
	if len(f.frames) == 0 {
		t.Fatalf("no outgoing DHCP message, want type %d", typ)
	}
	b := f.frames[0]
	f.frames = f.frames[1:]
	frame := dhcpFrame(t, b)
	ip, h, ok := pkt.EthernetIP(b, frame)
	sport, dport, body, udp := pkt.UDPPayload(ip)
	if !ok || !udp || sport.Port() != 68 || dport.Port() != 67 || frame.Src != dhcpHostMAC || frame.Dst != dstMAC || h.Src != src || h.Dst != dst {
		t.Fatalf("unexpected DHCP envelope: %x", b)
	}
	if len(body) < 240 || body[0] != 1 || !bytes.Equal(body[28:34], dhcpHostMAC[:]) || !bytes.Equal(dhcpOption(body, 53), []byte{typ}) {
		t.Fatalf("invalid DHCP message, want type %d: %x", typ, body)
	}
	return body
}

// dhcpOption returns an option value from a client-generated message.
func dhcpOption(body []byte, code byte) []byte {
	for o := body[240:]; len(o) >= 2 && o[0] != 255 && len(o) >= 2+int(o[1]); o = o[2+int(o[1]):] {
		if o[0] == code {
			return o[2 : 2+int(o[1])]
		}
	}
	return nil
}

func replyPayload(typ byte, xid uint32, server netip.Addr) []byte {
	address := dhcpAddress
	if typ == pkt.DHCPNak {
		address = netip.IPv4Unspecified()
	}
	s := server.As4()
	return testkit.BOOTP(2, xid, netip.Addr{}, address, dhcpHostMAC, 0,
		[]byte{53, 1, typ}, []byte{54, 4, s[0], s[1], s[2], s[3]},
		[]byte{1, 4, 255, 255, 255, 0}, []byte{3, 4, 192, 0, 2, 254}, []byte{6, 4, 192, 0, 2, 53},
		[]byte{51, 4, 0, 0, 0x0e, 0x10}, []byte{58, 4, 0, 0, 7, 0x08}, []byte{59, 4, 0, 0, 0x0c, 0x4e})
}

func (f *dhcpFixture) reply(t *testing.T, typ byte, xid uint32, server netip.Addr, mac pkt.MAC) {
	t.Helper()
	b := pkt.UDP4Frame(pkt.BroadcastMAC, mac, server, dhcpBroadcast, 67, 68, replyPayload(typ, xid, server))
	in, consumed := f.client.ParseReply(b, dhcpFrame(t, b))
	if !consumed {
		t.Fatalf("reply of type %d was not consumed", typ)
	}
	f.client.Receive(f.now, in)
}

func (f *dhcpFixture) checkLease(t *testing.T, n int, server netip.Addr) *Lease {
	t.Helper()
	if len(f.leases) != n {
		t.Fatalf("got %d lease updates, want %d", len(f.leases), n)
	}
	l := f.leases[n-1]
	if l == nil || l.Addr != netip.PrefixFrom(dhcpAddress, 24) || l.Router != dhcpRouterIP || l.Server != server || len(l.DNS) != 1 || l.DNS[0] != dhcpDNS {
		t.Fatalf("lease %+v", l)
	}
	if l.Time != time.Hour || l.T1 != 30*time.Minute || l.T2 != 3150*time.Second || !l.Acquired.Equal(f.now) || !l.Expiry().Equal(f.now.Add(time.Hour)) {
		t.Errorf("lease timing %v/%v/%v acquired %v", l.T1, l.T2, l.Time, l.Acquired)
	}
	return l
}

func (f *dhcpFixture) acquire(t *testing.T) *Lease {
	t.Helper()
	discover := f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	xid := binary.BigEndian.Uint32(discover[4:])
	offer := replyPayload(pkt.DHCPOffer, xid, dhcpServerIP)
	for _, b := range [][]byte{
		pkt.UDP4Frame(dhcpServerMAC, dhcpServerMAC, dhcpServerIP, dhcpAddress, 67, 68, offer),
		pkt.UDP4Frame(pkt.BroadcastMAC, dhcpServerMAC, dhcpServerIP, dhcpAddress, 67, 67, offer),
	} {
		if _, consumed := f.client.ParseReply(b, dhcpFrame(t, b)); consumed {
			t.Errorf("consumed traffic for another client or port: %x", b)
		}
	}
	f.reply(t, pkt.DHCPOffer, xid, dhcpServerIP, dhcpServerMAC)
	request := f.next(t, pkt.DHCPRequest, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	if binary.BigEndian.Uint32(request[4:]) != xid || !bytes.Equal(dhcpOption(request, 50), dhcpAddress.AsSlice()) ||
		!bytes.Equal(dhcpOption(request, 54), dhcpServerIP.AsSlice()) {
		t.Fatalf("incorrect selecting DHCPREQUEST: %x", request)
	}
	f.reply(t, pkt.DHCPAck, xid, dhcpServerIP, dhcpServerMAC)
	return f.checkLease(t, 1, dhcpServerIP)
}

func TestDHCPClientAcquiresAndEndsLease(t *testing.T) {
	f := newDHCPFixture(false)
	l := f.acquire(t)
	f.client.FinishLease(l, LeaseRelease)
	release := f.next(t, pkt.DHCPRelease, dhcpServerMAC, dhcpAddress, dhcpServerIP)
	if !bytes.Equal(release[12:16], dhcpAddress.AsSlice()) || !bytes.Equal(dhcpOption(release, 54), dhcpServerIP.AsSlice()) || dhcpOption(release, 50) != nil {
		t.Errorf("incorrect DHCPRELEASE: %x", release)
	}

	f.client.FinishLease(l, LeaseDecline)
	decline := f.next(t, pkt.DHCPDecline, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	if !bytes.Equal(decline[12:16], netip.IPv4Unspecified().AsSlice()) || !bytes.Equal(dhcpOption(decline, 50), dhcpAddress.AsSlice()) ||
		!bytes.Equal(dhcpOption(decline, 54), dhcpServerIP.AsSlice()) {
		t.Errorf("incorrect DHCPDECLINE: %x", decline)
	}
	f.client.FinishLease(l, 0)
	if len(f.frames) != 0 {
		t.Errorf("invalid lease end sent %x", f.frames)
	}

	f.client.Close()
	f.client.Close()
	if len(f.leases) != 2 || f.leases[1] != nil || !f.client.Deadline().IsZero() {
		t.Fatalf("close did not withdraw once: leases %v, deadline %v", f.leases, f.client.Deadline())
	}
}

func TestDHCPClientRenewsAndRebinds(t *testing.T) {
	f := newDHCPFixture(false)
	l := f.acquire(t)
	f.now = l.Acquired.Add(l.T1)
	f.client.Advance(f.now.Add(-time.Nanosecond))
	if len(f.frames) != 0 || !f.client.Deadline().Equal(f.now) {
		t.Fatal("renewal did not wait for T1")
	}
	f.client.Advance(f.now)
	unicast := f.next(t, pkt.DHCPRequest, dhcpServerMAC, dhcpAddress, dhcpServerIP)
	xid := binary.BigEndian.Uint32(unicast[4:])
	if !bytes.Equal(unicast[12:16], dhcpAddress.AsSlice()) || dhcpOption(unicast, 50) != nil || dhcpOption(unicast, 54) != nil {
		t.Fatalf("incorrect renewing DHCPREQUEST: %x", unicast)
	}
	f.reply(t, pkt.DHCPAck, xid+1, dhcpServerIP, dhcpServerMAC)
	f.reply(t, pkt.DHCPAck, xid, dhcpServerIP, dhcpServerMAC)
	l = f.checkLease(t, 2, dhcpServerIP)

	// Enter renewal with less than the retry floor left before T2.
	t2 := l.Acquired.Add(l.T2)
	f.now = t2.Add(-30 * time.Second)
	f.client.Advance(f.now)
	f.next(t, pkt.DHCPRequest, dhcpServerMAC, dhcpAddress, dhcpServerIP)
	if !f.client.Deadline().Equal(t2) {
		t.Fatalf("renewal retry at %v, want T2 %v", f.client.Deadline(), t2)
	}
	f.now = t2
	f.client.Advance(f.now)
	broadcast := f.next(t, pkt.DHCPRequest, pkt.BroadcastMAC, dhcpAddress, dhcpBroadcast)
	if !bytes.Equal(broadcast[12:16], dhcpAddress.AsSlice()) || dhcpOption(broadcast, 50) != nil || dhcpOption(broadcast, 54) != nil {
		t.Fatalf("incorrect rebinding DHCPREQUEST: %x", broadcast)
	}
	otherIP := netip.MustParseAddr("192.0.2.2")
	otherMAC := pkt.MAC{2, 0, 0, 0, 0, 0x0c}
	f.reply(t, pkt.DHCPAck, binary.BigEndian.Uint32(broadcast[4:]), otherIP, otherMAC)
	l = f.checkLease(t, 3, otherIP)
	f.now = l.Acquired.Add(l.T1)
	f.client.Advance(f.now)
	f.next(t, pkt.DHCPRequest, otherMAC, dhcpAddress, otherIP)
	f.now = l.Expiry()
	f.client.Advance(f.now)
	f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	if len(f.leases) != 4 || f.leases[3] != nil {
		t.Fatalf("lease was not withdrawn at expiry: %v", f.leases)
	}
}

func TestDHCPClientNAK(t *testing.T) {
	f := newDHCPFixture(true)
	l := f.acquire(t)
	f.now = l.Acquired.Add(l.T1)
	f.client.Advance(f.now)
	request := f.next(t, pkt.DHCPRequest, dhcpServerMAC, dhcpAddress, dhcpServerIP)
	xid := binary.BigEndian.Uint32(request[4:])
	f.reply(t, pkt.DHCPNak, xid+1, dhcpServerIP, dhcpServerMAC)
	if len(f.leases) != 1 || len(f.frames) != 0 {
		t.Fatal("NAK with a different transaction ID changed the lease")
	}
	f.reply(t, pkt.DHCPNak, xid, dhcpServerIP, dhcpServerMAC)
	if len(f.leases) != 2 || f.leases[1] != nil {
		t.Fatalf("NAK did not withdraw the lease: %v", f.leases)
	}
	f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
}

func TestDHCPClientLinkUp(t *testing.T) {
	f := newDHCPFixture(false)
	f.up = false
	f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	f.now = f.client.Deadline()
	f.client.Advance(f.now)
	f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	f.up = true
	f.client.LinkUp(f.now)
	f.client.LinkUp(f.now)
	f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	if len(f.frames) != 0 {
		t.Fatal("duplicate link-up sent another discovery")
	}
}

func TestDHCPClientLongLeaseDeadlines(t *testing.T) {
	f := newDHCPFixture(false)
	discover := f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	xid := binary.BigEndian.Uint32(discover[4:])
	f.reply(t, pkt.DHCPOffer, xid, dhcpServerIP, dhcpServerMAC)
	f.next(t, pkt.DHCPRequest, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)

	body := testkit.BOOTP(2, xid, netip.Addr{}, dhcpAddress, dhcpHostMAC, 0,
		[]byte{53, 1, pkt.DHCPAck}, []byte{51, 4, 0xff, 0xff, 0xff, 0xfe})
	b := pkt.UDP4Frame(pkt.BroadcastMAC, dhcpServerMAC, dhcpServerIP, dhcpBroadcast, 67, 68, body)
	in, consumed := f.client.ParseReply(b, dhcpFrame(t, b))
	if !consumed {
		t.Fatal("long lease ACK was not consumed")
	}
	f.client.Receive(f.now, in)
	if len(f.leases) != 1 || f.leases[0] == nil {
		t.Fatalf("long lease was not acquired: %v", f.leases)
	}
	l := f.leases[0]
	if want := 0xfffffffe * time.Second; l.Time != want || l.T1 != want/2 || l.T2 != want-want/8 {
		t.Fatalf("invalid long lease timing: lease %v, T1 %v, T2 %v", l.Time, l.T1, l.T2)
	}
	if !f.client.Deadline().Equal(f.now.Add(l.T1)) {
		t.Fatalf("first deadline %v, want T1 %v", f.client.Deadline(), f.now.Add(l.T1))
	}
}

func TestSharedEthernetDHCPIdentity(t *testing.T) {
	f := &dhcpFixture{up: true}
	cfg := f.config()
	cfg.ClientID = pkt.MAC{2, 0, 0, 0, 0, 88}
	NewDHCP(cfg).Advance(at(5000))
	body := f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
	if !bytes.Equal(dhcpOption(body, 61), append([]byte{1}, cfg.ClientID[:]...)) {
		t.Fatal("member identity lost on shared link")
	}
}
