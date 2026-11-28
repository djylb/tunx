package pkt_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/djylb/tunx/pkt"
)

func TestBcastLimit(t *testing.T) {
	t0 := time.Unix(1000, 0)
	t.Run("burst is one second and refills at the rate", func(t *testing.T) {
		l := pkt.NewBcastLimit(2, 0)
		for i := range 2 {
			if !l.Allow(t0, false, 100) {
				t.Fatalf("frame %d inside the burst was dropped", i)
			}
		}
		if l.Allow(t0, false, 100) {
			t.Fatal("frame beyond the burst was allowed")
		}
		if l.Allow(t0.Add(400*time.Millisecond), false, 100) {
			t.Fatal("0.8 token must not pay for a frame")
		}
		if !l.Allow(t0.Add(500*time.Millisecond), false, 100) {
			t.Fatal("one token has accrued after 500 ms at 2 pps")
		}
		if l.Allow(t0.Add(500*time.Millisecond), false, 100) {
			t.Fatal("the refilled token was spent twice")
		}
		// A long idle period never banks more than one second.
		later := t0.Add(time.Hour)
		for i := range 2 {
			if !l.Allow(later, false, 100) {
				t.Fatalf("frame %d after idle was dropped", i)
			}
		}
		if l.Allow(later, false, 100) {
			t.Fatal("idle time banked more than one second of burst")
		}
	})
	t.Run("byte budget", func(t *testing.T) {
		l := pkt.NewBcastLimit(0, 100)
		if !l.Allow(t0, false, 60) {
			t.Fatal("first frame within 100 bytes was dropped")
		}
		if l.Allow(t0, false, 60) {
			t.Fatal("second frame exceeds the remaining 40 bytes")
		}
		if !l.Allow(t0, false, 40) {
			t.Fatal("a frame that fits exactly was dropped")
		}
		if l.Allow(t0, false, 1) {
			t.Fatal("the budget must be empty")
		}
		if l.Allow(t0, false, 101) {
			t.Fatal("a frame larger than one second of bytes can never pass")
		}
	})
	t.Run("classes are independent", func(t *testing.T) {
		l := pkt.NewBcastLimit(1, 0)
		if !l.Allow(t0, false, 10) || l.Allow(t0, false, 10) {
			t.Fatal("other bucket must hold exactly one token")
		}
		if !l.Allow(t0, true, 10) {
			t.Fatal("exhausting the other class starved control traffic")
		}
		if l.Allow(t0, true, 10) {
			t.Fatal("control bucket must hold exactly one token")
		}
	})
	t.Run("non-positive rates are unlimited", func(t *testing.T) {
		for _, l := range []pkt.BcastLimit{pkt.NewBcastLimit(0, 0), pkt.NewBcastLimit(-1, -1), {}} {
			for range 1000 {
				if !l.Allow(t0, true, 65535) || !l.Allow(t0, false, 65535) {
					t.Fatal("an unlimited limiter dropped a frame")
				}
			}
		}
	})
	t.Run("clock going backwards does not refill", func(t *testing.T) {
		l := pkt.NewBcastLimit(1, 0)
		if !l.Allow(t0, false, 1) {
			t.Fatal("first frame dropped")
		}
		if l.Allow(t0.Add(-time.Hour), false, 1) {
			t.Fatal("a backwards clock created tokens")
		}
	})
}

func ExampleNewBcastLimit() {
	now := time.Unix(0, 0)
	limit := pkt.NewBcastLimit(1, 0) // one frame per second per class
	fmt.Println(limit.Allow(now, false, 300))
	fmt.Println(limit.Allow(now, false, 300)) // the same instant: over the limit
	fmt.Println(limit.Allow(now, true, 60))   // control frames have their own bucket
	fmt.Println(limit.Allow(now.Add(time.Second), false, 300))
	// Output:
	// true
	// false
	// true
	// true
}
