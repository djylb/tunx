package l2switch

import (
	"strconv"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

func benchMAC(i int) pkt.MAC {
	return pkt.MAC{0xfe, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i), 0}
}

// A full table: every new MAC evicts the entry idle longest.
func BenchmarkLearnEvict(b *testing.B) {
	for _, n := range []int{64, 4096} {
		b.Run(fmtN(n), func(b *testing.B) {
			clk := timeshim.NewFake(time.Unix(1_700_000_000, 0))
			s := New(Config{Attacher: &attacher{shared: true}, MaxMACs: -1, MACsTotal: n, Clock: clk})
			s.shared, _ = s.c.Attacher.Open(nil)
			ep := &Endpoint{Owner: 1, Conn: discard{}}
			s.eps[1] = ep
			for i := range n {
				s.learn(ep, macKey{MAC: benchMAC(i)}, clk.Now())
			}
			now := clk.Now().Add(EvictIdle)
			b.ResetTimer()
			for i := range b.N {
				now = now.Add(EvictIdle)
				if s.learn(ep, macKey{MAC: benchMAC(n + i)}, now) == nil {
					b.Fatal("not learned")
				}
			}
		})
	}
}

// A broadcast on one of an owner's per-MAC ports in a large table.
func BenchmarkPrimaryPort(b *testing.B) {
	for _, n := range []int{64, 4096} {
		b.Run(fmtN(n), func(b *testing.B) {
			clk := timeshim.NewFake(time.Unix(1_700_000_000, 0))
			s := New(Config{Attacher: &attacher{}, MaxMACs: -1, Clock: clk})
			for o := int64(1); o <= 4; o++ {
				s.eps[o] = &Endpoint{Owner: o, Conn: discard{}}
			}
			for i := range n {
				s.bindMAC(s.eps[int64(i%4+1)], macKey{MAC: benchMAC(i)}, clk.Now(), nil)
			}
			pm := macKey{MAC: benchMAC(n - 1)}
			frame := bcast(macLAN)
			b.ResetTimer()
			for range b.N {
				s.fromLAN(frame, &pm, nil)
			}
		})
	}
}

func fmtN(n int) string { return "n=" + strconv.Itoa(n) }
