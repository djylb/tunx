package pkt

import "time"

// bucket is a token bucket over packets per second and bytes per second.
// A rate ≤ 0 is unlimited. The burst is one
// second's worth. Not safe for concurrent use.
type bucket struct {
	pps, bps   float64
	tokP, tokB float64
	last       time.Time
	started    bool
}

func newBucket(pps, bps int64) bucket {
	b := bucket{pps: float64(pps), bps: float64(bps)}
	b.tokP, b.tokB = b.pps, b.bps
	return b
}

// allow takes one packet of n bytes at now.
func (b *bucket) allow(now time.Time, n int) bool {
	if b.started {
		d := now.Sub(b.last).Seconds()
		if d > 0 {
			b.tokP = min(b.pps, b.tokP+d*b.pps)
			b.tokB = min(b.bps, b.tokB+d*b.bps)
			b.last = now
		}
	} else {
		b.last = now
		b.started = true
	}
	if b.pps > 0 && b.tokP < 1 || b.bps > 0 && b.tokB < float64(n) {
		return false
	}
	if b.pps > 0 {
		b.tokP--
	}
	if b.bps > 0 {
		b.tokB -= float64(n)
	}
	return true
}

// BcastLimit are the two buckets of one link direction: control and
// the rest, so that mDNS/SSDP never crowd out ARP/ND/DHCP.
type BcastLimit struct{ ctrl, other bucket }

// NewBcastLimit returns a BcastLimit whose two buckets each allow pps
// packets and bps bytes per second (a rate <= 0 is unlimited).
func NewBcastLimit(pps, bps int64) BcastLimit {
	return BcastLimit{newBucket(pps, bps), newBucket(pps, bps)}
}

// Allow takes one frame of n bytes at now from the control bucket (ctrl)
// or the other one; false: the frame is over the limit and is dropped.
func (l *BcastLimit) Allow(now time.Time, ctrl bool, n int) bool {
	if ctrl {
		return l.ctrl.allow(now, n)
	}
	return l.other.allow(now, n)
}
