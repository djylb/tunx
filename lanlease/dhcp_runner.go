package lanlease

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

// DHCPRunner drives a DHCPClient in the goroutine calling Run. Deliver and
// LinkUp may be called concurrently, including from the client's callbacks.
type DHCPRunner struct {
	clock  *Clock
	client *DHCPClient
	in     *lifecycle.Queue[DHCPInput]
	ready  chan struct{}
	up     chan struct{}
}

// NewDHCPRunner prepares a DHCPv4 exchange. The times of its leases are those
// of clock; nil makes one on the system clock. If cfg.NextXID is nil, transaction IDs come from crypto/rand.
func NewDHCPRunner(clock *Clock, cfg DHCPConfig) *DHCPRunner {
	if clock == nil {
		clock = NewClock(nil)
	}
	if cfg.NextXID == nil {
		cfg.NextXID = func() uint32 {
			var b [4]byte
			_, _ = rand.Read(b[:])
			return binary.BigEndian.Uint32(b[:])
		}
	}
	in, err := lifecycle.NewQueue(lifecycle.QueueConfig[DHCPInput]{Capacity: 8, Full: lifecycle.Reject})
	if err != nil {
		panic(err) // Fixed capacity and policy are valid.
	}
	return &DHCPRunner{
		clock: clock, client: NewDHCP(cfg), in: in,
		ready: make(chan struct{}, 1), up: make(chan struct{}, 1),
	}
}

// Deliver parses a frame and reports whether the client consumed it.
// The caller can reuse b immediately. If eight replies are already pending
// or Run has exited, the new reply is consumed and discarded. Replies
// delivered before Run starts wait in the queue.
func (d *DHCPRunner) Deliver(b []byte, f pkt.Frame) bool {
	in, consumed := d.client.ParseReply(b, f)
	if consumed && d.in.Push(context.Background(), in) == nil {
		notify(d.ready)
	}
	return consumed
}

func notify(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// LinkUp signals that transmission is available. Pending signals coalesce.
func (d *DHCPRunner) LinkUp() { notify(d.up) }

// FinishLease sends a release or decline as in DHCPClient.FinishLease.
// Concurrent use with Run requires concurrency-safe NextXID and OnSend.
func (d *DHCPRunner) FinishLease(l *Lease, end LeaseEnd) {
	d.client.FinishLease(l, end)
}

// Run starts discovery and serializes replies, link signals and timer events.
// Call it once. When ctx ends, Run withdraws any lease and returns nil.
func (d *DHCPRunner) Run(ctx context.Context) error {
	defer d.client.Close()
	defer func() { _ = d.in.Close() }()
	var timer *timeshim.ChanTimer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var armed time.Time
	for ctx.Err() == nil {
		d.client.Advance(d.clock.Now())
		deadline := d.client.Deadline()
		var tick <-chan time.Time
		if !deadline.IsZero() {
			if timer == nil {
				timer = d.clock.NewTimerAt(deadline)
			} else if deadline != armed {
				timer.ResetAt(deadline)
			}
			tick = timer.C
		} else if timer != nil && !armed.IsZero() {
			timer.Stop()
		}
		armed = deadline
		select {
		case <-ctx.Done():
			return nil
		case <-tick:
			armed = time.Time{}
		case <-d.ready:
			// Take one reply per select so a burst cannot starve timers.
			if in, ok := d.in.TryPop(); ok {
				if d.in.Len() != 0 {
					notify(d.ready)
				}
				d.client.Receive(d.clock.Now(), in)
			}
		case <-d.up:
			d.client.LinkUp(d.clock.Now())
		}
	}
	return nil
}
