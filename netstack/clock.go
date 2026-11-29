package netstack

import (
	"time"

	"github.com/djylb/timeshim"
	"gvisor.dev/gvisor/pkg/tcpip"
)

type stackClock struct {
	epoch time.Time
	timeshim.Clock
}

func (c stackClock) NowMonotonic() tcpip.MonotonicTime {
	var zero tcpip.MonotonicTime
	return zero.Add(c.Now().Sub(c.epoch))
}

func (c stackClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	// The transport layer expects a separate goroutine even when the
	// injected clock runs its handlers synchronously.
	return stackTimer{c.Clock.AfterFunc(d, func() { go f() })}
}

type stackTimer struct{ timeshim.Timer }

func (t stackTimer) Reset(d time.Duration) { t.Timer.Reset(d) }
