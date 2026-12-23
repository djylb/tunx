package lanlease

import (
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

// wallStep is the least change of the wall clock that moves the results of
// Clock.Wall. Smaller differences come from the reading of two clocks.
const wallStep = 2 * time.Second

// Clock tells the time that the lifetimes of one link are measured in. It
// advances with the time that passes, sleep of the machine included, and
// changes of the wall clock do not move it. Its times look like wall times but
// are comparable only with those of the same Clock: use one for the
// DHCPRunner, Monitor, Probe, SLAAC and RATracker of a link, and convert a
// deadline with Wall to show it or to send it to another machine.
//
// A Clock is safe for concurrent use.
type Clock struct {
	base   timeshim.Clock
	line   *timeshim.Timeline
	alarms timeshim.Clock
	ahead  atomic.Int64 // of the wall clock, in nanoseconds
}

// NewClock returns the time of a link that begins now. A nil clock uses the
// system clock. Sleep is counted if the clock reports it, as the system clock
// does; see [timeshim.Timeline].
func NewClock(c timeshim.Clock) *Clock {
	c = timeshim.Or(c)
	line := timeshim.NewTimeline(c)
	return &Clock{base: c, line: line, alarms: timeshim.Wall(timeshim.NewAlarms(c, line.Check))}
}

// Now returns the current time of the link.
func (c *Clock) Now() time.Time { return c.line.Now().Round(0) }

// NewTimerAt returns a timer that fires once Now reaches at. After the machine
// slept it is at most a minute late, or on time if the clock's Wake is called.
func (c *Clock) NewTimerAt(at time.Time) *timeshim.ChanTimer {
	return timeshim.NewTimerAt(c.alarms, at)
}

// Wall converts a time of c to the wall time it falls on. The result for one
// deadline stays the same until the wall clock is set. A zero time stays zero.
func (c *Clock) Wall(at time.Time) time.Time {
	if at.IsZero() {
		return at
	}
	old := c.ahead.Load()
	ahead := int64(c.base.Now().Round(0).Sub(c.line.Check().Round(0)))
	if diff := time.Duration(ahead - old).Abs(); diff < wallStep {
		ahead = old
	} else {
		c.ahead.CompareAndSwap(old, ahead)
	}
	return at.Round(0).Add(time.Duration(ahead))
}
