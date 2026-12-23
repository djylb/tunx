package lanlease

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/internal/testkit"
	"github.com/djylb/tunx/pkt"
)

func deliverDHCP(t *testing.T, d *DHCPRunner, body []byte) {
	t.Helper()
	b := pkt.UDP4Frame(pkt.BroadcastMAC, dhcpServerMAC, dhcpServerIP, dhcpBroadcast, 67, 68, body)
	if !d.Deliver(b, dhcpFrame(t, b)) {
		t.Fatal("reply was not consumed")
	}
	clear(b) // The receive buffer can be reused before Run handles the reply.
}

func runDHCP(t *testing.T, d *DHCPRunner) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	synctest.Wait()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestDHCPRunnerTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(at(100))
		f := &dhcpFixture{}
		cfg := f.config()
		cfg.NextXID = nil
		d := NewDHCPRunner(NewClock(clock), cfg)
		checkTimer := func(want ...time.Time) {
			t.Helper()
			synctest.Wait()
			if got := clock.Deadlines(); !slices.Equal(got, want) {
				t.Fatalf("armed timers %v, want %v", got, want)
			}
		}

		// Both signals precede Run. With the link down each retry would
		// send another discovery and double its timeout.
		d.LinkUp()
		d.LinkUp()
		stop := runDHCP(t, d)
		defer stop()
		checkTimer(at(108))
		for range 2 {
			f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
		}
		f.up = true
		clock.Advance(8 * time.Second)
		checkTimer(at(124))
		discover := f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
		xid := binary.BigEndian.Uint32(discover[4:])

		clock.Advance(time.Second)
		deliverDHCP(t, d, replyPayload(pkt.DHCPOffer, xid, dhcpServerIP))
		checkTimer(at(113))
		f.next(t, pkt.DHCPRequest, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
		deliverDHCP(t, d, replyPayload(pkt.DHCPAck, xid, dhcpServerIP))
		f.now = clock.Now()
		checkTimer(f.now.Add(30 * time.Minute))
		l := f.checkLease(t, 1, dhcpServerIP)

		clock.Advance(l.T1)
		checkTimer(clock.Now().Add((l.T2 - l.T1) / 2))
		renew := f.next(t, pkt.DHCPRequest, dhcpServerMAC, dhcpAddress, dhcpServerIP)
		xid = binary.BigEndian.Uint32(renew[4:])
		deliverDHCP(t, d, testkit.BOOTP(2, xid, netip.Addr{}, dhcpAddress, dhcpHostMAC, 0,
			[]byte{53, 1, pkt.DHCPAck}, []byte{51, 4, 255, 255, 255, 255}))
		checkTimer()
		if len(f.leases) != 2 || f.leases[1] == nil || !f.leases[1].Expiry().IsZero() {
			t.Fatalf("expected an infinite renewal, got %v", f.leases)
		}
	})
}

func TestDHCPRunnerOverflowAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(at(100))
		f := &dhcpFixture{up: true, now: clock.Now()}
		d := NewDHCPRunner(NewClock(clock), f.config())
		if d.Deliver(nil, pkt.Frame{}) {
			t.Fatal("consumed unrelated frame")
		}
		// Fill the queue before starting the consumer. Malformed replies
		// count too. The offer must fit and only the ninth reply is lost.
		for range 7 {
			deliverDHCP(t, d, nil)
		}
		deliverDHCP(t, d, replyPayload(pkt.DHCPOffer, 1, dhcpServerIP))
		ack := replyPayload(pkt.DHCPAck, 1, dhcpServerIP)
		deliverDHCP(t, d, ack)
		stop := runDHCP(t, d)
		defer func() {
			stop()
			deliverDHCP(t, d, ack)
			if len(clock.Deadlines()) != 0 || len(f.leases) != 2 || f.leases[1] != nil {
				t.Fatalf("after shutdown: timers %v, leases %v", clock.Deadlines(), f.leases)
			}
		}()
		f.next(t, pkt.DHCPDiscover, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
		f.next(t, pkt.DHCPRequest, pkt.BroadcastMAC, netip.IPv4Unspecified(), dhcpBroadcast)
		if len(f.leases) != 0 {
			t.Fatal("overflow ACK installed a lease")
		}
		deliverDHCP(t, d, ack)
		synctest.Wait()
		d.FinishLease(f.checkLease(t, 1, dhcpServerIP), LeaseRelease)
		f.next(t, pkt.DHCPRelease, dhcpServerMAC, dhcpAddress, dhcpServerIP)
	})
}
