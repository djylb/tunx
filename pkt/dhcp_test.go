package pkt_test

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/tunx/pkt"
)

// manualClock never fires its timers: the exchange below is driven by frames.
type manualClock struct{ now time.Time }

func (c manualClock) Now() time.Time { return c.now }
func (manualClock) NewTimer(time.Duration) (<-chan time.Time, func() bool) {
	return make(chan time.Time), func() bool { return true }
}

// dhcpBody returns the UDP payload of a frame the client sent.
func dhcpBody(t *testing.T, frame []byte) []byte {
	t.Helper()
	f := parse(t, frame)
	ip, _, ok := pkt.EthernetIP(frame, f)
	if !ok {
		t.Fatalf("frame %x carries no IP packet", frame)
	}
	_, _, body, ok := pkt.UDPPayload(ip)
	if !ok {
		t.Fatalf("frame %x carries no UDP payload", frame)
	}
	return body
}

// dhcpOption returns the value of option code in a DHCP body.
func dhcpOption(body []byte, code byte) []byte {
	for o := body[240:]; len(o) >= 2 && o[0] != 255; o = o[2+int(o[1]):] {
		if o[0] == code {
			return o[2 : 2+int(o[1])]
		}
	}
	return nil
}

func recv(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-ch:
		return b
	case <-time.After(10 * time.Second): // only a guard against a hung client
		t.Fatal("the client sent nothing")
		return nil
	}
}

func TestDHCPClientAcquiresAndEndsLease(t *testing.T) {
	var (
		server  = netip.MustParseAddr("192.0.2.1")
		router  = netip.MustParseAddr("192.0.2.254")
		dns     = netip.MustParseAddr("192.0.2.53")
		offered = netip.MustParseAddr("192.0.2.77")
		now     = time.Unix(5000, 0)
	)
	sent := make(chan []byte, 8)
	var mu sync.Mutex
	var leases []*pkt.Lease
	got := make(chan struct{}, 4)
	c := pkt.NewDHCP(macHost, func(b []byte) bool { sent <- append([]byte(nil), b...); return true },
		func(l *pkt.Lease) {
			mu.Lock()
			leases = append(leases, l)
			mu.Unlock()
			got <- struct{}{}
		}, manualClock{now}, slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	reply := func(typ byte, xid uint32) []byte {
		opts := [][]byte{dhcpType(typ), {54, 4, 192, 0, 2, 1}, {1, 4, 255, 255, 255, 0}, {3, 4, 192, 0, 2, 254}, {6, 4, 192, 0, 2, 53},
			{51, 4, 0, 0, 0x0e, 0x10}, {58, 4, 0, 0, 7, 0x08}, {59, 4, 0, 0, 0x0c, 0x4e}}
		return udpEth(pkt.BroadcastMAC, macServer, ap(server, 67), ap(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 68), bootp(2, xid, netip.Addr{}, offered, macHost, 0, opts...))
	}
	deliver := func(frame []byte) bool { return c.Deliver(frame, parse(t, frame)) }

	// DISCOVER is broadcast from the client MAC.
	discover := recv(t, sent)
	df := parse(t, discover)
	body := dhcpBody(t, discover)
	if df.Dst != pkt.BroadcastMAC || df.Src != macHost || body[0] != 1 || string(body[28:34]) != string(macHost[:]) || dhcpOption(body, 53)[0] != pkt.DHCPDiscover {
		t.Fatalf("first frame is not a broadcast DHCPDISCOVER from the client: %x", discover)
	}
	xid := binary.BigEndian.Uint32(body[4:])

	// Frames for another station or another port are not the client's.
	if other := udpEth(macServer, macServer, ap(server, 67), ap(offered, 68), bootp(2, xid, netip.Addr{}, offered, macHost, 0, dhcpType(2))); deliver(other) {
		t.Error("a frame addressed to another MAC was consumed")
	}
	if other := udpEth(pkt.BroadcastMAC, macServer, ap(server, 67), ap(offered, 67), bootp(2, xid, netip.Addr{}, offered, macHost, 0, dhcpType(2))); deliver(other) {
		t.Error("a datagram to port 67 was consumed")
	}
	if !deliver(reply(pkt.DHCPOffer, xid)) {
		t.Fatal("the offer was not consumed")
	}

	// REQUEST selects the offered address and server.
	request := dhcpBody(t, recv(t, sent))
	if dhcpOption(request, 53)[0] != pkt.DHCPRequest || netip.AddrFrom4([4]byte(dhcpOption(request, 50))) != offered || netip.AddrFrom4([4]byte(dhcpOption(request, 54))) != server {
		t.Fatalf("second frame is not a selecting DHCPREQUEST: %x", request)
	}
	if binary.BigEndian.Uint32(request[4:]) != xid {
		t.Error("the request changed the transaction ID")
	}
	if !deliver(reply(pkt.DHCPAck, xid)) {
		t.Fatal("the ack was not consumed")
	}
	<-got
	mu.Lock()
	l := leases[0]
	mu.Unlock()
	if l.Addr != netip.PrefixFrom(offered, 24) || l.Router != router || l.Server != server || len(l.DNS) != 1 || l.DNS[0] != dns {
		t.Fatalf("lease %+v", l)
	}
	if l.Time != time.Hour || l.T1 != 30*time.Minute || l.T2 != 3150*time.Second || !l.Acquired.Equal(now) || !l.Expiry().Equal(now.Add(time.Hour)) {
		t.Errorf("lease timing %v/%v/%v acquired %v", l.T1, l.T2, l.Time, l.Acquired)
	}

	// Releasing goes to the server MAC that answered.
	c.FinishLease(l, pkt.LeaseRelease)
	release := recv(t, sent)
	if rf := parse(t, release); rf.Dst != macServer {
		t.Errorf("release sent to %x, want the server MAC", rf.Dst)
	}
	if rb := dhcpBody(t, release); dhcpOption(rb, 53)[0] != pkt.DHCPRelease || netip.AddrFrom4([4]byte(rb[12:16])) != offered {
		t.Errorf("not a DHCPRELEASE for the leased address: %x", rb)
	}
	c.FinishLease(l, pkt.LeaseDecline)
	decline := dhcpBody(t, recv(t, sent))
	if dhcpOption(decline, 53)[0] != pkt.DHCPDecline || netip.AddrFrom4([4]byte(dhcpOption(decline, 50))) != offered {
		t.Errorf("not a DHCPDECLINE of the leased address: %x", decline)
	}
	c.FinishLease(l, 0)
	select {
	case b := <-sent:
		t.Errorf("an invalid lease end sent %x", b)
	default:
	}

	// Ending the context withdraws the lease.
	cancel()
	<-done
	<-got
	mu.Lock()
	defer mu.Unlock()
	if last := leases[len(leases)-1]; last != nil {
		t.Errorf("the final apply got %+v, want nil", last)
	}
}

func TestDHCPClientDefaults(t *testing.T) {
	// A nil clock and logger select system time and the default logger.
	c := pkt.NewDHCP(macHost, func([]byte) bool { return true }, func(*pkt.Lease) {}, nil, nil)
	if c == nil {
		t.Fatal("no client")
	}
	c.LinkUp()
	c.LinkUp() // a second notification does not block
}
