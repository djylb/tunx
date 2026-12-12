package lanlease

import (
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/djylb/tunx/pkt"
)

func TestRATrackerRouter(t *testing.T) {
	var r RATracker
	a := netip.MustParseAddr("fe80::1")
	b := a.Next()
	var none netip.Addr
	for _, tc := range []struct {
		now     int64
		from    netip.Addr
		seconds int64
		changed bool
		want    netip.Addr
		until   int64
	}{
		{100, a, 10, true, a, 110},
		{101, b, 20, false, a, 110},
		{102, b, 0, false, a, 110},
		{103, a, 2, false, a, 105},
		{105, b, 10, true, b, 115}, // Replace at expiry without Advance.
		{106, b, 0, true, none, 106},
		{107, a, 5, true, a, 112},
	} {
		changed, _ := r.Learn(at(tc.now), pkt.RouterAdvertisement{Router: tc.from, Lifetime: time.Duration(tc.seconds) * time.Second})
		if got, end := r.Router(); changed != tc.changed || got != tc.want || !end.Equal(at(tc.until)) {
			t.Fatalf("at %d: changed %t, router %v until %v, want %t, %v until %v",
				tc.now, changed, got, end, tc.changed, tc.want, at(tc.until))
		}
	}
	if next := r.Advance(at(112), true); !next.IsZero() {
		t.Fatal("scheduled expired router", next)
	}
	if got, _ := r.Router(); got.IsValid() {
		t.Fatal("retained expired router", got)
	}
}

func TestRATrackerLifetimes(t *testing.T) {
	var r RATracker
	clock := timeshim.NewFake(at(100))
	pub := netip.MustParsePrefix("2001:db8:1::8/64")
	ula := netip.MustParsePrefix("fd00:1::8/64")
	router := netip.MustParseAddr("fe80::1")
	learn := func(addr netip.Prefix, gw, preferred, valid int64, changed, restart bool) {
		t.Helper()
		got, restarted := r.Learn(clock.Now(), pkt.RouterAdvertisement{
			Router: router, Lifetime: time.Duration(gw) * time.Second,
			Prefixes: []pkt.PrefixInformation{{
				Prefix: addr.Masked(), Autonomous: true, OnLink: true,
				Preferred: time.Duration(preferred) * time.Second, Valid: time.Duration(valid) * time.Second,
			}},
		})
		var want []netip.Prefix
		if restart {
			want = []netip.Prefix{addr.Masked()}
		}
		if got != changed || !slices.Equal(restarted, want) {
			t.Fatalf("%v: router changed %t, restarted %v, want %t, %v", addr, got, restarted, changed, want)
		}
	}
	check := func(next time.Time, routes ...netip.Prefix) {
		t.Helper()
		if got := r.Advance(clock.Now(), true); !got.Equal(next) {
			t.Fatalf("at %v: next change %v, want %v", clock.Now(), got, next)
		}
		if got := r.OnLink(clock.Now(), nil); !slices.Equal(got, routes) {
			t.Fatalf("at %v: on-link %v, want %v", clock.Now(), got, routes)
		}
	}

	learn(pub, 100, 70, 80, true, true)
	learn(ula, 100, 85, 95, false, true)
	r.Record(clock.Now(), map[netip.Prefix]bool{pub: true, ula: true}, nil)
	check(at(170), pub.Masked(), ula.Masked())
	learn(pub, 7, 2, 4, false, false)
	check(at(102), pub.Masked(), ula.Masked())
	clock.Advance(2 * time.Second)
	check(at(104), pub.Masked(), ula.Masked())
	if l, ok := r.Prefix(pub.Masked()); !ok || !l.PreferredUntil.Equal(clock.Now()) || !l.ValidUntil.Equal(at(104)) {
		t.Fatal("expected a deprecated but valid prefix", l)
	}
	clock.Advance(2 * time.Second)
	check(at(107), ula.Masked())
	clock.Advance(3 * time.Second)
	check(at(185), ula.Masked())
	if got, _ := r.Router(); got.IsValid() {
		t.Fatal("shortened router lifetime ignored")
	}

	learn(ula, 30, 0, 0, true, true)
	check(at(137))
	r.Record(clock.Now(), map[netip.Prefix]bool{pub: true, ula: false}, nil)
	if l, ok := r.Prefix(ula.Masked()); !ok || !l.ValidUntil.Equal(clock.Now()) {
		t.Fatal("lost withdrawal while address was still listed", l)
	}
	learn(pub, 30, 5, 10, false, true) // Restart after expiry.
	learn(ula, 30, 5, 10, false, true) // Restart after withdrawal.
	check(at(108), pub.Masked(), ula.Masked())
}

func TestRATrackerObservation(t *testing.T) {
	var r RATracker
	p := v6.Masked()
	ra := pkt.RouterAdvertisement{Router: netip.MustParseAddr("fe80::1"), Prefixes: []pkt.PrefixInformation{{
		Prefix: p, Autonomous: true, Preferred: 5 * time.Second, Valid: 10 * time.Second,
	}}}
	r.Learn(at(100), ra)
	if !r.HasPrefixes() || !r.Advance(at(100), false).Equal(at(105)) || !r.Advance(at(100), true).Equal(at(101)) {
		t.Fatal("DAD retry must depend on address observation")
	}
	other := netip.MustParsePrefix("fd01::8/64")
	r.Record(at(101), map[netip.Prefix]bool{v6: false, other: true}, nil)
	if !r.Advance(at(101), true).Equal(at(102)) {
		t.Fatal("tentative address or another prefix suppressed DAD retry")
	}
	r.Record(at(102), map[netip.Prefix]bool{v6: true}, nil)
	if !r.Advance(at(102), true).Equal(at(105)) || !maps.Collect(r.Observed())[v6] {
		t.Fatal("preferred address did not stop DAD retry")
	}
	r.Record(at(103), nil, errFault)
	if got := maps.Collect(r.Observed()); !maps.Equal(got, map[netip.Prefix]bool{v6: false}) {
		t.Fatal("failed observation must retain addresses as non-preferred", got)
	}
	if !r.Advance(at(103), true).Equal(at(104)) || !r.Advance(at(105), true).Equal(at(110)) {
		t.Fatal("retry should resume on error and end at deprecation")
	}
	r.Record(at(110), nil, errFault)
	if !r.HasPrefixes() || !r.Advance(at(110), true).IsZero() {
		t.Fatal("failed observation should retain expiry without a timer")
	}
	if removed := r.Record(at(111), map[netip.Prefix]bool{other: true}, nil); !slices.Equal(removed, []netip.Prefix{p}) || r.HasPrefixes() {
		t.Fatal("address disappeared without removing prefix", removed)
	}
}

func TestRATrackerOnLink(t *testing.T) {
	var r RATracker
	a := netip.MustParsePrefix("2001:db8::/48")
	b := netip.MustParsePrefix("2001:db8:1::/64")
	c := netip.MustParsePrefix("2001:db8:2::/64")
	ignored := netip.MustParsePrefix("2001:db8:3::/56")
	router := netip.MustParseAddr("fe80::1")
	r.Learn(at(100), pkt.RouterAdvertisement{Router: router, Lifetime: time.Hour})
	changed, restarted := r.Learn(at(100), pkt.RouterAdvertisement{Router: router.Next(), Prefixes: []pkt.PrefixInformation{
		{Prefix: c, OnLink: true, Valid: time.Minute},
		{Prefix: b, OnLink: true, Valid: 3 * time.Second},
		{Prefix: a, OnLink: true, Autonomous: true, Preferred: time.Second, Valid: time.Minute},
		{Prefix: ignored, Autonomous: true, Valid: time.Minute},
		{Prefix: b, Autonomous: true, Preferred: 5 * time.Second, Valid: 10 * time.Second},
	}})
	if changed || !slices.Equal(restarted, []netip.Prefix{b}) {
		t.Fatal("PIOs must be independent of router selection", changed, restarted)
	}
	if _, ok := r.Prefix(ignored); ok {
		t.Fatal("accepted autonomous non-/64")
	}
	if l, _ := r.Prefix(a); l != (PrefixLifetime{OnLinkUntil: at(160)}) {
		t.Fatal("non-/64 got SLAAC lifetimes", l)
	}
	base := []netip.Prefix{c, ignored, ignored}
	if got := r.OnLink(at(100), base[:1]); !slices.Equal(got, []netip.Prefix{c, a, b}) || base[1] != ignored {
		t.Fatal("route order, duplicate or backing array changed", got, base)
	}
	if !r.Advance(at(100), false).Equal(at(103)) {
		t.Fatal("missing independent on-link expiry")
	}
	r.Record(at(103), nil, nil)
	if got := r.OnLink(at(103), nil); !slices.Equal(got, []netip.Prefix{a, c}) || !r.Advance(at(103), false).Equal(at(105)) {
		t.Fatal("on-link expiry affected SLAAC", got)
	}
}
