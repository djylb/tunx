package linkbinding

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
)

// DefaultTimeout is the default confirmation window.
const DefaultTimeout = 15 * time.Second

// Protocol and configuration errors.
var (
	ErrInvalid  = errors.New("linkbinding: invalid configuration or control message")
	ErrReadback = errors.New("linkbinding: incomplete device readback")
	ErrTimeout  = errors.New("linkbinding: confirmation deadline reached")
)

// Signal sends one ordered control message. Writes must honor ctx and may
// enqueue to the peer. Callbacks must not synchronously reenter the binding.
type Signal func(ctx context.Context, m Message) error

// AddressSource returns the current trusted, probed address configuration.
// The provider rounds its deadlines down to whole seconds before comparing
// and offering it.
type AddressSource func(ctx context.Context) (Snapshot, error)

// Config holds the timing of one endpoint. Each end is configured
// independently; the two ends need not agree.
type Config struct {
	// Clock tells the wall time that address deadlines are compared with and
	// times the confirmation window and retries; nil uses the system clock.
	// Deadlines that passed while the machine slept, or because the wall clock
	// was set, are noticed within a minute on the system clock and on a
	// [timeshim.AlarmClock], whose Wake makes it immediate. Share one
	// timeshim.Alarms between bindings to wake them together. On other clocks
	// AfterFunc alone decides.
	Clock timeshim.Clock
	// Timeout is the confirmation window of one offer; zero means
	// DefaultTimeout. When it ends, the pending addresses are withdrawn, and
	// the binding closes if no family is left.
	Timeout time.Duration
	// Retry separates attempts after a failed install or a missing receipt;
	// zero means one second.
	Retry time.Duration
}

// Provider publishes offers. A zero InitialVersion draws a fresh generation.
// Use a fresh authenticated channel on reconnect.
type Provider struct {
	Config
	InitialVersion Version
}

// Client verifies and acknowledges offers. Callbacks are optional, run
// serially, may query Path and must not call mutating Binding methods.
type Client struct {
	Config
	// OnChange receives the surviving confirmed configuration, or a zero
	// version while an offer is pending.
	OnChange func(Snapshot, Version)
	// OnRetryError observes a failed device installation or readback before
	// another attempt.
	OnRetryError func(Version, error)
}

// Path is the confirmed part of one family. A zero Address denies traffic.
type Path struct {
	Address netip.Prefix
	Gateway netip.Addr
	// PreferredUntil ends use for new flows; zero is infinite.
	PreferredUntil time.Time
	// ValidUntil ends the address; zero is infinite.
	ValidUntil time.Time
	Version    Version
}

type paths struct {
	v4, v6 Path
	server netip.Addr
}

func (s Snapshot) paths() paths {
	p := paths{v4: Path{ValidUntil: s.Expires4}, v6: Path{ValidUntil: s.Valid6, PreferredUntil: s.Preferred6}, server: s.Server}
	for _, a := range s.Addresses {
		if a.Addr().Is4() {
			p.v4.Address = a
		} else {
			p.v6.Address = a
		}
	}
	for _, a := range s.Gateways {
		if a.Is4() {
			p.v4.Gateway = a
		} else {
			p.v6.Gateway = a
		}
	}
	return p
}

func live(end, now time.Time) bool { return end.IsZero() || now.Before(end) }

// shorten returns the earlier of two deadlines, treating zero as never.
func shorten(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func retained(old, next Path, now time.Time) Path {
	if old.Address != next.Address || old.Gateway != next.Gateway || !live(old.ValidUntil, now) {
		return Path{}
	}
	old.ValidUntil = shorten(old.ValidUntil, next.ValidUntil)
	old.PreferredUntil = shorten(old.PreferredUntil, next.PreferredUntil)
	return old
}

// Binding owns the offer generation, both confirmation deadlines and the
// family gates. Use the returned pointer. Its zero value denies all traffic.
type Binding struct {
	mu                       sync.Mutex
	opts                     Config
	wall                     timeshim.Clock     // Address deadlines.
	line                     *timeshim.Timeline // The confirmation window and retries.
	ctx                      context.Context    //nolint:containedctx // The session owns cancellation of its timer and in-flight signal writes.
	cancel                   context.CancelCauseFunc
	stop                     func() bool
	signal                   Signal
	source                   AddressSource
	device                   Device
	onChange                 func(Snapshot, Version)
	onRetryError             func(Version, error)
	current                  Snapshot
	active                   atomic.Pointer[paths]
	until                    time.Time      // End of the confirmation window on line.
	timer                    timeshim.Timer // For the window or a retry, nil if neither is pending.
	expiry                   timeshim.Timer // For the next address deadline, nil if none is pending.
	generation               uint64
	version, confirmed       Version
	applied, touched, closed bool
	closeErr                 error
	done                     chan struct{}
}

func start(ctx context.Context, s Signal, o Config) (*Binding, error) {
	if ctx == nil || s == nil || o.Retry < 0 || o.Timeout < 0 {
		return nil, ErrInvalid
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	o.Clock = timeshim.Or(o.Clock)
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Retry == 0 {
		o.Retry = time.Second
	}
	ctx, cancel := context.WithCancelCause(ctx)
	return &Binding{ctx: ctx, cancel: cancel, signal: s, opts: o, wall: timeshim.Wall(o.Clock), line: timeshim.NewTimeline(o.Clock), done: make(chan struct{})}, nil
}

// moment is one reading of both times of a binding. Address deadlines are wall
// times. The confirmation window and retries are durations, which setting the
// wall clock must not change.
type moment struct{ wall, line time.Time }

func (b *Binding) now() moment { return moment{wall: b.wall.Now(), line: b.line.Check()} }

func (b *Binding) watch() {
	b.stop = context.AfterFunc(b.ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.finish(context.Cause(b.ctx))
	})
}

// Serve sends the first offer and returns its pending binding. Refresh after
// a source change and feed peer receipts to Receive.
func (p Provider) Serve(ctx context.Context, signal Signal, source AddressSource) (*Binding, error) {
	if source == nil || p.InitialVersion > maxVersion {
		return nil, ErrInvalid
	}
	if p.InitialVersion == 0 {
		v, err := NewVersion(nil)
		if err != nil {
			return nil, err
		}
		p.InitialVersion = v
	}
	// The failure path below ends the binding with finish, which cancels its
	// context and closes done; success hands ownership to the caller, who
	// calls Close.
	//goland:noinspection GoResourceLeak
	b, err := start(ctx, signal, p.Config)
	if err != nil {
		return nil, err
	}
	b.source = source
	b.version = p.InitialVersion - 1
	b.mu.Lock()
	defer b.mu.Unlock()
	b.watch()
	if err = b.refresh(ctx, true); err != nil {
		b.finish(err)
		return nil, err
	}
	return b, nil
}

// Attach returns a closed-to-traffic binding ready to receive its first offer.
func (c Client) Attach(ctx context.Context, signal Signal, device Device) (*Binding, error) {
	if device.Install == nil || device.Verified == nil || device.Layer != tunx.L3 && device.Layer != tunx.L2 {
		return nil, ErrInvalid
	}
	b, err := start(ctx, signal, c.Config)
	if err != nil {
		return nil, err
	}
	b.device, b.onChange, b.onRetryError = device, c.OnChange, c.OnRetryError
	b.mu.Lock()
	b.watch()
	b.mu.Unlock()
	return b, nil
}

// Path returns current confirmed ownership, checking the clock even when a
// timer or device operation is delayed. It is safe on a nil binding.
func (b *Binding) Path(f Family) Path {
	if b == nil {
		return Path{}
	}
	state := b.active.Load()
	if state == nil || b.ctx.Err() != nil {
		return Path{}
	}
	var p Path
	switch f {
	case IPv4:
		p = state.v4
	case IPv6:
		p = state.v6
	}
	if !live(p.ValidUntil, b.wall.Now()) {
		return Path{}
	}
	return p
}

// Preferred reports whether new traffic may use a confirmed family.
func (b *Binding) Preferred(f Family) bool {
	p := b.Path(f)
	return p.Address.IsValid() && live(p.PreferredUntil, b.wall.Now())
}

// Refresh reads a new source snapshot. Snapshots equal after rounding
// deadlines to whole seconds retain the generation.
func (b *Binding) Refresh() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return net.ErrClosed
	}
	if b.source == nil {
		return ErrInvalid
	}
	err := b.refresh(b.ctx, false)
	if err != nil {
		b.finish(err)
	}
	return err
}

func (b *Binding) refresh(ctx context.Context, first bool) error {
	s, err := b.source(ctx)
	if err != nil {
		return err
	}
	s = s.normalized()
	if !s.valid() {
		return ErrInvalid
	}
	if !first && b.current.equal(s) {
		return nil
	}
	if b.version == maxVersion {
		return ErrInvalid
	}
	b.offer(b.version+1, s)
	out := s.clone()
	now := b.now()
	err = b.send(ctx, Message{Version: b.version, Offer: &out})
	b.schedule(now, false)
	return err
}

func (b *Binding) offer(v Version, s Snapshot) {
	now := b.now()
	p := s.paths()
	if old := b.active.Load(); old != nil {
		p.v4, p.v6 = retained(old.v4, p.v4, now.wall), retained(old.v6, p.v6, now.wall)
		if p.server != old.server {
			p.v4 = Path{}
		}
		b.active.Store(&p)
	}
	b.version, b.current, b.until, b.applied = v, s.clone(), now.line.Add(b.opts.Timeout), false
}

// Receive processes one whole message. True reports a verified current
// receipt. Obsolete receipts are harmless. Protocol and send failures close
// the binding; an installation failure schedules a retry without an ACK.
func (b *Binding) Receive(m Message) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return false, net.ErrClosed
	}
	ok, err := b.receive(m)
	if err != nil {
		b.finish(err)
	}
	return ok, err
}

func (b *Binding) receive(m Message) (bool, error) {
	if !m.Version.valid() {
		return false, ErrInvalid
	}
	if m.Offer != nil {
		if b.source != nil {
			return false, ErrInvalid
		}
		if m.Version < b.version {
			return false, nil
		}
		if !m.Offer.valid() || b.version != 0 && m.Version > b.version+1 || m.Version == b.version && !b.current.equal(*m.Offer) {
			return false, ErrInvalid
		}
		if m.Version != b.version {
			b.offer(m.Version, *m.Offer)
		}
		return false, b.apply()
	}
	if m.Version > b.version {
		if b.source != nil {
			return false, nil
		}
		return false, ErrInvalid
	}
	if m.Version != b.version || !b.confirmable() {
		return false, nil
	}
	if b.source != nil {
		if err := b.send(b.ctx, Message{Version: b.version}); err != nil {
			return false, err
		}
	} else if !b.applied || !b.device.Verified() {
		b.readbackFailed(ErrReadback)
		b.schedule(b.now(), true)
		return false, nil
	}
	if err := context.Cause(b.ctx); err != nil {
		return false, err
	}
	// A successful echo receipts an ACK accepted within its deadline.
	// Delivery can wake the peer before the write returns. The client
	// rechecks after readback; both data paths still check lease expiry.
	if b.source == nil && !b.confirmable() {
		return false, nil
	}
	b.confirmed = b.version
	p := b.current.paths()
	if p.v4.Address.IsValid() {
		p.v4.Version = b.confirmed
	}
	if p.v6.Address.IsValid() {
		p.v6.Version = b.confirmed
	}
	b.active.Store(&p)
	b.notify(b.current, b.version)
	b.schedule(b.now(), false)
	return true, nil
}

func (b *Binding) readbackFailed(err error) {
	if err == nil {
		err = ErrReadback
	}
	if b.onRetryError != nil {
		b.onRetryError(b.version, err)
	}
	b.applied = false
	if b.confirmed == b.version {
		b.confirmed = 0
		b.until = b.line.Check().Add(b.opts.Timeout)
		b.active.Store(nil)
		b.notify(Snapshot{}, 0)
	}
}

func (b *Binding) send(ctx context.Context, m Message) error {
	ctx, cancel := timeshim.WithTimeout(ctx, b.opts.Clock, b.opts.Timeout)
	defer cancel()
	return b.signal(ctx, m)
}

func (b *Binding) confirmable() bool {
	now := b.now()
	return live(b.current.Expires4, now.wall) && live(b.current.Valid6, now.wall) && (b.confirmed == b.version || now.line.Before(b.until))
}

func (b *Binding) notify(s Snapshot, v Version) {
	if b.onChange != nil {
		b.onChange(s.clone(), v)
	}
}

func (b *Binding) apply() error {
	now := b.now()
	s := b.current.clone()
	pending := b.confirmed != b.version
	timedOut := pending && !now.line.Before(b.until)
	for _, f := range []Family{IPv4, IPv6} {
		end := s.Expires4
		if f == IPv6 {
			end = s.Valid6
		}
		if !live(end, now.wall) || timedOut && !b.Path(f).Address.IsValid() {
			s = s.without(f)
		}
	}
	if pending || len(s.Addresses) == 0 {
		b.notify(Snapshot{}, 0)
	} else {
		b.notify(s, b.version)
	}
	addrs, gws := s.Addresses, s.Gateways
	if b.device.Layer == tunx.L3 {
		for i, a := range addrs {
			addrs[i] = netip.PrefixFrom(a.Addr(), a.Addr().BitLen())
		}
		gws = nil
	}
	b.touched = true
	err := b.device.Install(Plan{Addresses: addrs, Gateways: gws})
	b.applied = err == nil && b.device.Verified()
	if !b.applied {
		b.readbackFailed(err)
	}
	if b.applied && b.confirmable() {
		if err = b.send(b.ctx, Message{Version: b.version}); err != nil {
			return err
		}
	}
	b.schedule(now, !b.applied || pending && b.confirmable())
	return nil
}

// schedule replaces the timers by those of the current state. What passed after
// now, such as during a device installation, is due at once.
func (b *Binding) schedule(now moment, retry bool) {
	b.disarm()
	generation := b.generation
	fire := func() { b.fire(generation) }

	var next time.Time
	if retry {
		next = now.line.Add(b.opts.Retry)
	}
	// Without a surviving family the end of the window closes the binding,
	// also if it was slept through and is noticed here first.
	if b.confirmed != b.version && (b.until.After(now.line) || !b.surviving()) {
		next = shorten(next, b.until)
	}
	if !next.IsZero() {
		b.timer = b.opts.Clock.AfterFunc(next.Sub(b.line.Check()), fire)
	}

	if b.source != nil {
		return
	}
	next = time.Time{}
	ends := []time.Time{b.current.Expires4, b.current.Valid6, b.current.Preferred6}
	if a := b.active.Load(); a != nil {
		ends = append(ends, a.v4.ValidUntil, a.v6.ValidUntil, a.v6.PreferredUntil)
	}
	for _, end := range ends {
		if end.After(now.wall) {
			next = shorten(next, end)
		}
	}
	if !next.IsZero() {
		b.expiry = timeshim.AfterFuncAt(b.wall, next, fire)
	}
}

// fire handles either timer unless the state has been scheduled anew since.
func (b *Binding) fire(generation uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil || b.generation != generation {
		return
	}
	if b.confirmed != b.version && !b.line.Check().Before(b.until) && !b.surviving() {
		b.finish(ErrTimeout)
		return
	}
	if b.source != nil {
		return
	}
	if err := b.apply(); err != nil {
		b.finish(err)
	}
}

// surviving reports whether a family has a confirmed address.
func (b *Binding) surviving() bool {
	return b.Path(IPv4).Address.IsValid() || b.Path(IPv6).Address.IsValid()
}

func (b *Binding) disarm() {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	if b.expiry != nil {
		b.expiry.Stop()
		b.expiry = nil
	}
	b.generation++
}

func (b *Binding) finish(cause error) {
	if b.closed {
		return
	}
	b.closed = true
	b.cancel(cause)
	b.active.Store(nil)
	b.disarm()
	if b.stop != nil {
		b.stop()
	}
	if b.touched {
		b.closeErr = b.device.Install(Plan{})
		if b.closeErr == nil && !b.device.Verified() {
			b.closeErr = ErrReadback
		}
	}
	b.notify(Snapshot{}, 0)
	close(b.done)
}

// Done closes after teardown (including a final device withdrawal).
func (b *Binding) Done() <-chan struct{} { return b.done }

// Err reports the terminal cause, or nil while running.
func (b *Binding) Err() error { return context.Cause(b.ctx) }

// Close fences traffic immediately, stops timers and withdraws any installed
// plan. It is safe to repeat and returns any device cleanup error.
func (b *Binding) Close() error {
	b.cancel(net.ErrClosed)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.finish(net.ErrClosed)
	return b.closeErr
}
