package linkbinding

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
)

var v4 = netip.MustParsePrefix("192.0.2.7/24")
var v6 = netip.MustParsePrefix("fd00::7/64")
var errFault = errors.New("injected failure")

func at(sec int64) time.Time { return time.Unix(sec, 0) }

type fixture struct {
	p, c             *Binding
	now              *timeshim.Fake
	out, back        []Message
	src, observed    Snapshot
	seq              Version
	installed        []netip.Prefix
	gws              []netip.Addr
	deviceOK, readOK bool
	sendErr          error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{src: Snapshot{Addresses: []netip.Prefix{v4, v6}}, now: timeshim.NewFake(time.Unix(100, 0)), deviceOK: true, readOK: true}
	o := Config{Clock: f.now}
	var err error
	f.p, err = (Provider{Config: o, InitialVersion: 24}).Serve(t.Context(), func(_ context.Context, m Message) error { f.out = append(f.out, m); return f.sendErr }, func(context.Context) (Snapshot, error) { return f.src, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.p.Close() })
	f.c, err = (Client{Config: o, OnChange: func(s Snapshot, v Version) { f.observed, f.seq = s, v }}).Attach(t.Context(), func(_ context.Context, m Message) error { f.back = append(f.back, m); return f.sendErr }, Device{Layer: tunx.L2, Install: func(p Plan) error {
		f.installed, f.gws = p.Addresses, p.Gateways
		if !f.deviceOK {
			return errFault
		}
		return nil
	}, Verified: func() bool { return f.readOK }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.c.Close() })
	return f
}

func deliver(t *testing.T, b *Binding, m Message, want bool) {
	t.Helper()
	ok, err := b.Receive(m)
	if err != nil || ok != want {
		t.Fatalf("receive version %d = %v, %v; want %v", m.Version, ok, err, want)
	}
}
func (f *fixture) exchange(t *testing.T) {
	t.Helper()
	deliver(t, f.c, f.out[len(f.out)-1], false)
	deliver(t, f.p, f.back[len(f.back)-1], true)
	deliver(t, f.c, f.out[len(f.out)-1], true)
}

func TestInstallReadbackAndLostEcho(t *testing.T) {
	f := newFixture(t)
	first := f.out[0]
	f.deviceOK = false
	deliver(t, f.c, first, false)
	f.deviceOK, f.readOK = true, false
	f.now.Advance(time.Second)
	if len(f.back) != 0 {
		t.Fatal("acknowledged partial installation")
	}
	f.readOK = true
	f.now.Advance(time.Second)
	deliver(t, f.p, f.back[0], true)
	if f.c.Path(IPv4).Address.IsValid() {
		t.Fatal("missing echo admitted traffic")
	}
	f.now.Advance(time.Second)
	if len(f.back) != 2 {
		t.Fatal("missing retry")
	}
	deliver(t, f.p, f.back[1], true)
	f.readOK = false
	deliver(t, f.c, f.out[1], false)
	f.readOK = true
	f.now.Advance(time.Second)
	deliver(t, f.c, f.out[2], true)
	if f.seq != 24 || f.c.Path(IPv4).Address != v4 || f.p.Path(IPv6).Address != v6 {
		t.Fatal(f.seq, f.observed)
	}
	deliver(t, f.c, first, false)
	deliver(t, f.p, f.back[len(f.back)-1], true)
	deliver(t, f.c, f.out[len(f.out)-1], true)
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	if f.out[len(f.out)-1].Offer != nil {
		t.Fatal("equal refresh changed generation")
	}
}

func TestPerFamilyRenegotiation(t *testing.T) {
	f := newFixture(t)
	f.exchange(t)
	f.src.Server = netip.MustParseAddr("192.0.2.1")
	f.src.Expires4 = at(135)
	f.src.Gateways = []netip.Addr{f.src.Server}
	f.src.Preferred6, f.src.Valid6 = at(105), at(110)
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	deliver(t, f.c, f.out[len(f.out)-1], false)
	for _, b := range []*Binding{f.p, f.c} {
		if b.Path(IPv4).Address.IsValid() || b.Path(IPv6).Address != v6 {
			t.Fatal("wrong pending family")
		}
		deliver(t, b, Message{Version: 24}, false)
	}
	f.exchange(t)
	f.now.Advance(5 * time.Second)
	if f.c.Preferred(IPv6) || f.c.Path(IPv6).Address != v6 {
		t.Fatal("deprecation changed validity")
	}
	f.now.Advance(5 * time.Second)
	if f.seq != 25 || !slices.Equal(f.installed, []netip.Prefix{v4}) || !slices.Equal(f.observed.Addresses, f.installed) {
		t.Fatal(f.seq, f.installed, f.observed)
	}
	deliver(t, f.c, Message{Version: 25}, false)
	deliver(t, f.p, Message{Version: 25}, false)
	f.src.Valid6, f.src.Preferred6 = at(200), at(150)
	f.src.Expires4 = at(120) // shorten v4 immediately
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	deliver(t, f.c, f.out[len(f.out)-1], false)
	if f.c.Path(IPv6).Address.IsValid() || !f.c.Path(IPv4).ValidUntil.Equal(at(120)) {
		t.Fatal("unconfirmed extension or lost cut")
	}
	f.now.Advance(10 * time.Second)
	if f.c.Path(IPv4).Address.IsValid() || f.p.Path(IPv4).Address.IsValid() {
		t.Fatal("expired family active")
	}
}

func TestTimeoutDoesNotExtendOnReplay(t *testing.T) {
	f := newFixture(t)
	first := f.out[0]
	deliver(t, f.c, first, false)
	f.now.Advance(10 * time.Second)
	deliver(t, f.c, first, false)
	f.now.Advance(5 * time.Second)
	for _, b := range []*Binding{f.c, f.p} {
		select {
		case <-b.Done():
		default:
			t.Fatal("timeout did not release session")
		}
		if !errors.Is(b.Err(), ErrTimeout) {
			t.Fatal(b.Err())
		}
	}
	if len(f.installed) != 0 {
		t.Fatal("pending plan survived timeout")
	}
}

func TestTimeoutKeepsPreviouslyConfirmedFamily(t *testing.T) {
	f := newFixture(t)
	f.exchange(t)
	f.src.Addresses = []netip.Prefix{v6, netip.MustParsePrefix("192.0.2.8/24")}
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	offer := f.out[len(f.out)-1]
	deliver(t, f.c, offer, false)
	f.now.Advance(DefaultTimeout)
	for _, b := range []*Binding{f.p, f.c} {
		deliver(t, b, Message{Version: offer.Version}, false)
		if b.Path(IPv6).Address != v6 || b.Path(IPv4).Address.IsValid() {
			t.Fatal("wrong surviving family")
		}
	}
	if !slices.Equal(f.installed, []netip.Prefix{v6}) {
		t.Fatal(f.installed)
	}
	f.src = Snapshot{}
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	f.exchange(t)
	if f.c.Path(IPv6).Address.IsValid() || len(f.installed) != 0 {
		t.Fatal("withdrawal left addresses")
	}
}

func TestSameSecondKeepsVersion(t *testing.T) {
	f := newFixture(t)
	f.src = Snapshot{Addresses: []netip.Prefix{v6}, Preferred6: at(200).Add(time.Millisecond), Valid6: at(300).Add(time.Millisecond)}
	if err := f.p.Refresh(); err != nil {
		t.Fatal(err)
	}
	f.exchange(t)
	sent := len(f.out)
	f.src.Preferred6, f.src.Valid6 = at(200).Add(time.Second/2), at(300).Add(time.Second/2)
	if err := f.p.Refresh(); err != nil || len(f.out) != sent {
		t.Fatal("same-second change sent a new version", err)
	}
	for _, b := range []*Binding{f.p, f.c} {
		if p := b.Path(IPv6); p.PreferredUntil != at(200) || p.ValidUntil != at(300) {
			t.Fatal(p)
		}
	}
	if o := f.out[sent-2].Offer; o == nil || o.Preferred6 != at(200) || o.Valid6 != at(300) {
		t.Fatal(f.out)
	}
}

func TestVersionAndMessageBounds(t *testing.T) {
	for _, m := range []Message{{}, {Version: 26, Offer: &Snapshot{}}, {Version: 24, Offer: &Snapshot{}}, {Version: 25}, {Version: maxVersion + 1}} {
		f := newFixture(t)
		f.exchange(t)
		if _, err := f.c.Receive(m); !errors.Is(err, ErrInvalid) || f.c.Path(IPv6).Address.IsValid() {
			t.Fatal(m, err)
		}
	}
	ctx := t.Context()
	s := Snapshot{}
	p, err := (Provider{InitialVersion: maxVersion}).Serve(ctx, func(context.Context, Message) error { return nil }, func(context.Context) (Snapshot, error) { return s, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	s.Addresses = []netip.Prefix{v4}
	if err = p.Refresh(); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestOwnershipAndTeardown(t *testing.T) {
	f := newFixture(t)
	f.exchange(t)
	f.src.Addresses[0] = netip.Prefix{} // source retains ownership
	f.observed.Addresses[0] = netip.Prefix{}
	f.out[0].Offer.Addresses[0] = netip.Prefix{}
	if f.p.Path(IPv4).Address != v4 || f.c.Path(IPv4).Address != v4 {
		t.Fatal("mutable snapshot escaped")
	}
	f.deviceOK = false
	err := f.c.Close()
	if !errors.Is(err, errFault) || !errors.Is(f.c.Close(), errFault) || !errors.Is(f.c.Err(), net.ErrClosed) {
		t.Fatal(err)
	}
	f.now.Advance(time.Hour)
	if f.seq != 0 || f.c.Path(IPv4).Address.IsValid() {
		t.Fatal("late callback after close")
	}
}

func TestCancelBlockedSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	s := Snapshot{}
	first := true
	p, err := (Provider{}).Serve(ctx, func(ctx context.Context, _ Message) error {
		if first {
			first = false
			return nil
		}
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}, func(context.Context) (Snapshot, error) { return s, nil })
	if err != nil {
		t.Fatal(err)
	}
	s.Addresses = []netip.Prefix{v4}
	var wg sync.WaitGroup
	wg.Go(func() { _ = p.Refresh() })
	<-started
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	<-p.Done()
}

func TestTransportAndSourceFailure(t *testing.T) {
	f := newFixture(t)
	f.sendErr = errFault
	if _, err := f.c.Receive(f.out[0]); !errors.Is(err, errFault) || !errors.Is(f.c.Err(), errFault) || len(f.installed) != 0 {
		t.Fatal(err)
	}
	signal := func(context.Context, Message) error { return errFault }
	if _, err := (Provider{}).Serve(t.Context(), signal, func(context.Context) (Snapshot, error) { return Snapshot{}, errFault }); !errors.Is(err, errFault) {
		t.Fatal(err)
	}
	if _, err := (Provider{}).Serve(t.Context(), signal, func(context.Context) (Snapshot, error) { return Snapshot{}, nil }); !errors.Is(err, errFault) {
		t.Fatal(err)
	}
	if _, err := (Client{}).Attach(t.Context(), signal, Device{}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

type configurable struct {
	report    tunx.Applied
	seen      []uint64
	addresses []netip.Prefix
}

func (d *configurable) Configure(version uint64, addrs []netip.Prefix, _ []tunx.Route) (tunx.Applied, error) {
	d.seen = append(d.seen, version)
	d.addresses = slices.Clone(addrs)
	return d.report, nil
}

func TestIPDeviceAndReadbackEvidence(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(100, 0))
	device := new(configurable)
	var retry error
	var receipts int
	c, err := (Client{Clock: clock, OnRetryError: func(v Version, e error) {
		if v != 77 {
			t.Fatal(v)
		}
		retry = e
	}}).Attach(t.Context(), func(context.Context, Message) error { receipts++; return nil }, IPDevice(device))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s := Snapshot{Addresses: []netip.Prefix{v4}}
	deliver(t, c, Message{Offer: &s, Version: 77}, false)
	if !errors.Is(retry, ErrReadback) || receipts != 0 || !slices.Equal(device.addresses, []netip.Prefix{netip.PrefixFrom(v4.Addr(), 32)}) {
		t.Fatal(retry, receipts, device.addresses)
	}
	device.report = tunx.Applied{V4: 1, V6: 1}
	clock.Advance(time.Second)
	deliver(t, c, Message{Version: 77}, true)
	if c.Path(IPv4).Version != 77 || receipts != 1 || !slices.Equal(device.seen, []uint64{1, 1, 1, 1}) {
		t.Fatal(c.Path(IPv4), receipts, device.seen)
	}
	device.report.V6 = 0
	deliver(t, c, Message{Version: 77}, false)
	if c.Path(IPv4).Address.IsValid() {
		t.Fatal("readback drift left a confirmed path")
	}
	device.report = tunx.Applied{V4: 2, V6: 2}
	if err = c.Close(); err != nil || len(device.addresses) != 0 {
		t.Fatal(err, device.addresses)
	}
}

func TestContextOwnsCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	installed := 0
	client, err := (Client{}).Attach(ctx, func(context.Context, Message) error { return nil }, Device{Layer: tunx.L2, Install: func(p Plan) error { installed = len(p.Addresses); return nil }, Verified: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, client, Message{Offer: &Snapshot{Addresses: []netip.Prefix{v4}}, Version: 1}, false)
	cancel()
	<-client.Done()
	if !errors.Is(client.Err(), context.Canceled) || installed != 0 {
		t.Fatal(client.Err(), installed)
	}
}

func TestBlockedWriteUsesConfirmationWindow(t *testing.T) {
	now := timeshim.NewFake(time.Unix(100, 0))
	entered := make(chan struct{})
	done := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := (Provider{Clock: now}).Serve(t.Context(), func(ctx context.Context, _ Message) error { close(entered); <-ctx.Done(); return ctx.Err() }, func(context.Context) (Snapshot, error) { return Snapshot{}, nil })
		done <- err
	})
	<-entered
	now.Advance(DefaultTimeout)
	wg.Wait()
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestInitialVersion(t *testing.T) {
	v, err := NewVersion(bytes.NewReader([]byte{0, 0, 0, 0, 0, 0, 0, 8}))
	if err != nil || v != 3 {
		t.Fatal(v, err)
	}
	if _, err = NewVersion(bytes.NewReader(nil)); err == nil {
		t.Fatal("empty entropy accepted")
	}
}

type writeClock struct {
	*timeshim.Fake
	offset time.Duration
}

func (c *writeClock) Now() time.Time { return c.Fake.Now().Add(c.offset) }

func TestEchoDeliveryAtDeadline(t *testing.T) {
	clock := &writeClock{Fake: timeshim.NewFake(time.Unix(100, 0))}
	p, err := (Provider{Clock: clock, InitialVersion: 10}).Serve(t.Context(), func(_ context.Context, m Message) error {
		if m.Offer == nil {
			clock.offset = DefaultTimeout
		} // delivery preceded completion of the write
		return nil
	}, func(context.Context) (Snapshot, error) { return Snapshot{Addresses: []netip.Prefix{v4}}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	deliver(t, p, Message{Version: 10}, true)
	if p.Path(IPv4).Version != 10 {
		t.Fatal("delivered echo lost its accepted version")
	}
}

func TestScheduleAbsoluteExpiryAcrossClockAdvance(t *testing.T) {
	start := time.Unix(100, 0)
	clock := timeshim.NewFake(start)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	b := &Binding{opts: Config{Clock: clock}, wall: clock, line: timeshim.NewTimeline(clock), ctx: ctx, cancel: cancel, done: make(chan struct{}), version: 1, until: start.Add(time.Second)}
	sampled := b.now()
	// Model advancement after the caller sampled now and before arming.
	clock.Advance(time.Second / 2)
	b.schedule(sampled, false)
	if b.timer == nil {
		t.Fatal("expiry timer was not armed")
	}
	clock.Advance(time.Second / 2)
	if b.timer != nil || !errors.Is(b.Err(), ErrTimeout) {
		t.Fatalf("expiry was not delivered at the absolute deadline: %v", b.Err())
	}
}

// sleeper is a machine whose timers and Local stand still while it sleeps and
// whose wall clock can be set.
type sleeper struct {
	*timeshim.Fake
	slept, set time.Duration
}

func (s *sleeper) Now() time.Time                 { return s.Fake.Now().Add(s.slept + s.set) }
func (s *sleeper) Local() time.Time               { return s.Fake.Now() }
func (s *sleeper) Elapsed() (time.Duration, bool) { return s.Fake.Now().Sub(at(0)) + s.slept, true }

// sleeping is a client on a sleeper whose device and peer always succeed.
type sleeping struct {
	*Binding
	host      *sleeper
	clock     *timeshim.Alarms
	installed []netip.Prefix
	acks      int
}

func newSleeping(t *testing.T) *sleeping {
	t.Helper()
	f := &sleeping{host: &sleeper{Fake: timeshim.NewFake(at(100))}}
	f.clock = timeshim.NewAlarms(f.host, nil)
	var err error
	f.Binding, err = (Client{Clock: f.clock}).Attach(t.Context(), func(context.Context, Message) error { f.acks++; return nil }, Device{
		Layer:    tunx.L2,
		Install:  func(p Plan) error { f.installed = p.Addresses; return nil },
		Verified: func() bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func (f *sleeping) wantTimers(t *testing.T, want int) {
	t.Helper()
	if n := f.host.Pending(); n != want {
		t.Fatalf("%d timers pending, want %d", n, want)
	}
}

func TestDeadlinePassesInSleep(t *testing.T) {
	for _, wake := range []bool{false, true} {
		f := newSleeping(t)
		s := Snapshot{Addresses: []netip.Prefix{v4, v6}, Server: netip.MustParseAddr("192.0.2.1"), Expires4: at(100).Add(time.Hour)}
		deliver(t, f.Binding, Message{Version: 1, Offer: &s}, false)
		deliver(t, f.Binding, Message{Version: 1}, true)
		f.wantTimers(t, 1)
		f.host.slept = 2 * time.Hour
		if wake {
			timeshim.Wake(f.clock)
			f.host.Advance(0) // runs what the wake started
		} else {
			f.host.Advance(time.Minute)
		}
		if !slices.Equal(f.installed, []netip.Prefix{v6}) {
			t.Fatalf("wake %v: the device kept %v", wake, f.installed)
		}
		f.wantTimers(t, 0) // no deadline is left
	}
}

func TestWallClockSetBack(t *testing.T) {
	f := newSleeping(t)
	s := Snapshot{Addresses: []netip.Prefix{v4}, Server: netip.MustParseAddr("192.0.2.1"), Expires4: at(100).Add(time.Hour)}
	deliver(t, f.Binding, Message{Version: 1, Offer: &s}, false)
	f.host.set = -24 * time.Hour
	for want := 2; want <= int(DefaultTimeout/time.Second); want++ {
		f.host.Advance(time.Second)
		if f.acks != want {
			t.Fatalf("%d receipts, want %d", f.acks, want)
		}
	}
	if err := f.Err(); err != nil {
		t.Fatal("closed within the confirmation window:", err)
	}
	f.host.Advance(time.Second)
	if !errors.Is(f.Err(), ErrTimeout) || len(f.installed) != 0 {
		t.Fatal("the confirmation window did not end", f.Err(), f.installed)
	}
	f.wantTimers(t, 0)
}

// An offer repeated after the window was slept through does not keep the
// binding open without a timer.
func TestWindowPassesInSleep(t *testing.T) {
	f := newSleeping(t)
	offer := Message{Version: 1, Offer: &Snapshot{Addresses: []netip.Prefix{v4}}}
	deliver(t, f.Binding, offer, false)
	f.host.slept = time.Hour
	deliver(t, f.Binding, offer, false)
	if f.acks != 1 || len(f.installed) != 0 {
		t.Fatal("the offer outlived its window", f.acks, f.installed)
	}
	f.host.Advance(0)
	if !errors.Is(f.Err(), ErrTimeout) {
		t.Fatal(f.Err())
	}
	f.wantTimers(t, 0)
}

func TestCloseLeavesNoTimer(t *testing.T) {
	f := newSleeping(t)
	s := Snapshot{Addresses: []netip.Prefix{v4}, Server: netip.MustParseAddr("192.0.2.1"), Expires4: at(100).Add(time.Hour)}
	deliver(t, f.Binding, Message{Version: 1, Offer: &s}, false)
	f.wantTimers(t, 2) // a retry and the deadline
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f.wantTimers(t, 0)
}
