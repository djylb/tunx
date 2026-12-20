package pkt

import (
	"testing"
	"time"
	"unsafe"
)

func TestAuditBcastLimitZeroTime(t *testing.T) {
	l := NewBcastLimit(1, 10)
	var now time.Time
	if !l.Allow(now, false, 10) {
		t.Fatal("initial frame should use the full bucket")
	}
	if !l.Allow(now.Add(time.Second), false, 10) {
		t.Fatal("a zero starting time suppressed the first second of refill")
	}
}

func TestAuditBcastLimitOutOfOrderTime(t *testing.T) {
	for _, control := range []bool{false, true} {
		for _, rates := range [][2]int64{{1, 0}, {0, 10}, {1, 10}} {
			l := NewBcastLimit(rates[0], rates[1])
			now := time.Unix(100, 0)
			if !l.Allow(now, control, 10) || !l.Allow(now.Add(time.Second), control, 10) {
				t.Fatal("initial one-second rate should allow both frames")
			}
			// A caller can read the clock before taking the bucket lock and
			// be delayed behind a caller that observed a later time.
			if l.Allow(now.Add(500*time.Millisecond), control, 10) {
				t.Fatal("a delayed timestamp refilled the exhausted bucket")
			}
			if l.Allow(now.Add(1500*time.Millisecond), control, 10) {
				t.Fatalf("rates=%v control=%v: a delayed timestamp credited elapsed time twice", rates, control)
			}
			if !l.Allow(now.Add(2*time.Second), control, 10) {
				t.Fatal("a full second should refill the bucket after a delayed event")
			}
		}
	}
}

func BenchmarkAuditBcastLimit(b *testing.B) {
	l := NewBcastLimit(10000, 10000000)
	now := time.Unix(100, 0)
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(time.Millisecond)
		if !l.Allow(now, false, 1000) {
			b.Fatal("unexpected rate rejection")
		}
	}
	b.ReportMetric(float64(unsafe.Sizeof(l)), "state-B")
}
