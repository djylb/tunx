package lanlease

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

// sleeper is a machine whose timers and Local stand still while it sleeps and
// whose wall clock can be set.
type sleeper struct {
	*timeshim.Fake
	slept, set time.Duration
}

func (s *sleeper) Now() time.Time                 { return s.Fake.Now().Add(s.slept + s.set) }
func (s *sleeper) Local() time.Time               { return s.Fake.Now() }
func (s *sleeper) Elapsed() (time.Duration, bool) { return s.Fake.Now().Sub(at(0)) + s.slept, true }

func TestClock(t *testing.T) {
	host := &sleeper{Fake: timeshim.NewFake(at(100))}
	c := NewClock(host)
	end := c.Now().Add(time.Hour)
	if got := c.Wall(end); !got.Equal(at(3700)) {
		t.Fatal("wall time", got)
	}
	if !c.Wall(time.Time{}).IsZero() {
		t.Fatal("an infinite deadline became finite")
	}

	host.set = -24 * time.Hour
	if got := end.Sub(c.Now()); got != time.Hour {
		t.Fatal("setting the wall clock left", got)
	}
	if got, want := c.Wall(end), host.Now().Add(time.Hour); !got.Equal(want) {
		t.Fatalf("wall time %v, want %v", got, want)
	}
	shown := c.Wall(end)
	host.set += time.Second // within the steps of the readings
	if got := c.Wall(end); !got.Equal(shown) {
		t.Fatal("a small difference moved the wall time to", got)
	}

	timer := c.NewTimerAt(end)
	defer timer.Stop()
	host.slept = 2 * time.Hour
	host.Advance(time.Minute)
	select {
	case <-timer.C:
	default:
		t.Fatal("the timer did not notice the sleep within a minute")
	}
	if c.Now().Before(end) {
		t.Fatal("sleep not counted", c.Now())
	}
}

// A lease ends in sleep, although the wall clock was set back meanwhile.
func TestDHCPRunnerSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := &sleeper{Fake: timeshim.NewFake(at(100))}
		f := &dhcpFixture{up: true}
		d := NewDHCPRunner(NewClock(host), f.config())
		stop := runDHCP(t, d)
		defer stop()
		deliverDHCP(t, d, replyPayload(pkt.DHCPOffer, 1, dhcpServerIP))
		deliverDHCP(t, d, replyPayload(pkt.DHCPAck, 1, dhcpServerIP))
		synctest.Wait()
		if len(f.leases) != 1 || f.leases[0] == nil {
			t.Fatal("no lease", f.leases)
		}
		host.slept, host.set = 2*f.leases[0].Time, -24*time.Hour
		host.Advance(time.Minute)
		synctest.Wait()
		if len(f.leases) != 2 || f.leases[1] != nil {
			t.Fatal("the lease outlived its time asleep", f.leases)
		}
	})
}
