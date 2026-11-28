package lanlease

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/tunx/pkt"
)

var (
	v4       = netip.MustParsePrefix("192.0.2.7/24")
	v6       = netip.MustParsePrefix("fd00::7/64")
	errFault = errors.New("injected failure")
)

func at(sec int64) time.Time { return time.Unix(sec, 0) }

type port struct {
	frames [][]byte
	short  bool
}

func (p *port) Write(b []byte) (int, error) {
	p.frames = append(p.frames, slices.Clone(b))
	if p.short {
		return 0, nil
	}
	return len(b), nil
}

func TestDualStackProbe(t *testing.T) {
	w := new(port)
	now := at(100)
	mac := pkt.MAC{2, 0, 0, 0, 0, 1}
	p, err := (ProbeConfig{Count: 2}).Start(now, w, mac, []netip.Prefix{v4, v6})
	if err != nil {
		t.Fatal(err)
	}
	for i, ip := range []netip.Addr{v4.Addr(), v6.Addr()} {
		n, ok := pkt.ParseNeighbor(w.frames[i])
		if !ok || n.Source != mac || n.Target != ip || !n.Sender.IsUnspecified() {
			t.Fatal(n)
		}
	}
	for _, when := range []time.Time{now, now.Add(time.Hour)} {
		if done, e := p.Advance(when); done || e != nil {
			t.Fatal(done, e)
		}
	}
	if len(w.frames) != 4 || !p.Deadline().Equal(now.Add(time.Hour+time.Second)) {
		t.Fatal(len(w.frames), p.Deadline())
	}
	if done, e := p.Advance(p.Deadline()); !done || e != nil {
		t.Fatal(done, e)
	}
	if conflict := p.Observe(pkt.GratuitousARP(pkt.MAC{2, 1}, v4.Addr())); conflict != v4.Addr() {
		t.Fatal(conflict)
	}
	if _, e := p.Advance(now); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	w.short = true
	if _, e := (ProbeConfig{}).Start(now, w, mac, []netip.Prefix{v4}); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal(e)
	}
	for _, bad := range []ProbeConfig{{Count: -1}, {Interval: -1}} {
		if _, e := bad.Start(now, w, mac, nil); !errors.Is(e, ErrInvalid) {
			t.Fatal(e)
		}
	}
	if _, e := (ProbeConfig{}).Start(now, w, pkt.MAC{1}, nil); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

func TestUpdate(t *testing.T) {
	now := at(100)
	inf := time.Duration(1<<32-1) * time.Second
	o := SelectOptions{MAC: pkt.MAC{2, 0, 0, 0, 0, 1}}
	router := netip.MustParseAddr("fe80::1")
	pio := pkt.PrefixInformation{OnLink: true, Autonomous: true, Prefix: v6.Masked(), Preferred: inf, Valid: inf}
	adv := pkt.RouterAdvertisement{Router: router, Lifetime: 3 * time.Second, Prefixes: []pkt.PrefixInformation{pio}}
	var current SLAAC
	for _, edit := range []func(*pkt.PrefixInformation){
		func(p *pkt.PrefixInformation) { p.OnLink = false }, func(p *pkt.PrefixInformation) { p.Autonomous = false },
		func(p *pkt.PrefixInformation) { p.Prefix = netip.PrefixFrom(v6.Addr(), 60) }, func(p *pkt.PrefixInformation) { p.Valid = time.Second },
	} {
		bad := pio
		edit(&bad)
		adv.Prefixes[0] = bad
		if got := current.Update(adv, now, o); got.Address.IsValid() {
			t.Fatal(got)
		}
	}
	adv.Prefixes[0] = pio
	deny := o
	deny.Allow = func(netip.Prefix) bool { return false }
	if got := current.Update(adv, now, deny); got.Address.IsValid() {
		t.Fatal(got)
	}
	high := pio
	high.Prefix = netip.MustParsePrefix("fd01::/64")
	adv.Prefixes = []pkt.PrefixInformation{high, pio}
	current = current.Update(adv, now, o)
	if current.Address != netip.MustParsePrefix("fd00::ff:fe00:1/64") || !current.NextChange().Equal(at(103)) ||
		!current.ValidUntil.IsZero() || !current.PreferredUntil.IsZero() {
		t.Fatal(current)
	}
	if after := current.At(now.Add(3 * time.Second)); !after.NextChange().IsZero() || after.Gateway(now).IsValid() || !after.Live(now) {
		t.Fatal(after)
	}
	adv.Router = netip.MustParseAddr("fe80::2")
	if updated := current.Update(adv, now, o); updated != current {
		t.Fatal("changed live router")
	}
	adv.Router = router
	adv.Prefixes = []pkt.PrefixInformation{pio}
	adv.Prefixes[0].Preferred = 0
	adv.Prefixes[0].Valid = 5 * time.Second
	next := current.Update(adv, now, o)
	if !next.PreferredUntil.Equal(now) || !next.Live(now) || next.At(now.Add(5*time.Second)).Address.IsValid() {
		t.Fatal(next)
	}
	adv.Prefixes = append(adv.Prefixes, high)
	if next = current.Update(adv, now, o); !high.Prefix.Contains(next.Address.Addr()) {
		t.Fatal("missed preferred replacement")
	}
	if got := current.Update(adv, now, SelectOptions{}); got != current {
		t.Fatal("accepted a zero MAC")
	}
}

func TestRouterSolicitation(t *testing.T) {
	mac := pkt.MAC{2, 1}
	b := RouterSolicitation(mac)
	f, ok := pkt.ParseFrame(b)
	if !ok || f.Src != mac || f.Dst != (pkt.MAC{0x33, 0x33, 0, 0, 0, 2}) {
		t.Fatal(f)
	}
	ip := b[f.L3Off:]
	h, ok := pkt.ParseIP(ip)
	if !ok || !h.Src.IsUnspecified() || h.Dst != netip.MustParseAddr("ff02::2") || ip[7] != 255 || h.Proto != pkt.ProtoICMPv6 || ip[40] != 133 {
		t.Fatal(h)
	}
	if pkt.Checksum(ip[40:], pkt.Pseudo6(h.Src, h.Dst, h.Proto, len(ip)-40)) != 0 {
		t.Fatal("invalid checksum")
	}
}

type monitorFixture struct {
	now      time.Time
	owned    []netip.Prefix
	changes  []Leases
	finishes []pkt.LeaseEnd
	reserve  bool
	refuse   bool
	m        *Monitor
}

func newMonitor(t *testing.T, static ...netip.Prefix) *monitorFixture {
	t.Helper()
	f := &monitorFixture{reserve: true, now: at(100)}
	c := Config{Port: new(port), MAC: pkt.MAC{2, 1}, Probes: ProbeConfig{Count: 1}, Static: static,
		OnReserve: func(a []netip.Prefix) bool {
			if f.refuse && len(a) != 0 || !f.reserve && slices.Contains(a, v4) {
				return false
			}
			f.owned = a
			return true
		},
		OnChange: func(l Leases) error { f.changes = append(f.changes, l); return nil },
		OnFinish: func(_ *pkt.Lease, end pkt.LeaseEnd) { f.finishes = append(f.finishes, end) },
	}
	m, err := New(f.now, c)
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	t.Cleanup(m.Close)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *monitorFixture) next(t *testing.T) {
	t.Helper()
	d := f.m.Deadline()
	if d.IsZero() {
		t.Fatal("missing deadline")
	}
	f.now = d
	must(t, f.m.Advance(f.now))
}

func (f *monitorFixture) checkDuplicate(t *testing.T, l *pkt.Lease, ra SLAAC) {
	t.Helper()
	m := f.m
	must(t, m.DHCP(f.now, l))
	must(t, m.SetSLAAC(f.now, ra))
	if !slices.Equal(f.owned, []netip.Prefix{v4, v6}) || len(f.changes) != 0 || m.SLAAC() != ra {
		t.Fatal(f.owned, f.changes)
	}
	n, ok := pkt.ParseNeighbor(pkt.GratuitousARP(pkt.MAC{2, 3}, v4.Addr()))
	if !ok {
		t.Fatal("ARP fixture")
	}
	consumed, e := m.Neighbor(f.now, n)
	must(t, e)
	if !consumed || !slices.Equal(f.finishes, []pkt.LeaseEnd{pkt.LeaseDecline}) || !slices.Equal(f.owned, []netip.Prefix{v6}) {
		t.Fatal(consumed, f.finishes, f.owned)
	}
	f.next(t)
	if last := f.changes[len(f.changes)-1]; last.SLAAC != ra || last.DHCP != nil {
		t.Fatal(last)
	}
	f.reserve = false
	must(t, m.DHCP(f.now, l))
	if !slices.Equal(f.finishes, []pkt.LeaseEnd{pkt.LeaseDecline, pkt.LeaseDecline}) {
		t.Fatal(f.finishes)
	}
	f.reserve = true
}

func TestMonitorRenewConflictExpire(t *testing.T) {
	f := newMonitor(t)
	m := f.m
	l := &pkt.Lease{Addr: v4, Server: netip.MustParseAddr("192.0.2.1"), Acquired: f.now, Time: 15 * time.Second}
	ra := SLAAC{Address: v6, Router: netip.MustParseAddr("fe80::1"), GatewayUntil: at(103), PreferredUntil: at(108), ValidUntil: at(109)}
	f.checkDuplicate(t, l, ra)
	must(t, m.DHCP(f.now, l))
	f.next(t)
	last := f.changes[len(f.changes)-1]
	if last.SLAAC != ra || last.DHCP.Addr != v4 || m.Leases().DHCP.Addr != v4 {
		t.Fatal(last)
	}
	l.Time = 4 * time.Second
	must(t, m.DHCP(f.now, l))
	f.next(t)
	if !m.SLAAC().GatewayUntil.IsZero() || !last.SLAAC.GatewayUntil.Equal(at(103)) {
		t.Fatal(m.SLAAC())
	}
	f.next(t)
	if got := f.changes[len(f.changes)-1]; got.DHCP != nil || got.SLAAC.Address != v6 {
		t.Fatal(got)
	}
	f.next(t)
	if got := f.changes[len(f.changes)-1]; got != (Leases{}) || !m.Deadline().IsZero() {
		t.Fatal(got)
	}
	l.Time = 0
	must(t, m.DHCP(f.now, l))
	m.Close()
	m.Close()
	if len(f.owned) != 0 || !slices.Equal(f.finishes, []pkt.LeaseEnd{pkt.LeaseDecline, pkt.LeaseDecline, pkt.LeaseRelease}) {
		t.Fatal(f.owned, f.finishes)
	}
	if e := m.Advance(f.now); !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
}

func TestReplacementDuringProbe(t *testing.T) {
	f := newMonitor(t)
	router := netip.MustParseAddr("fe80::1")
	first := SLAAC{Address: v6, Router: router, PreferredUntil: at(103), ValidUntil: at(104)}
	second := SLAAC{Router: router, Address: netip.MustParsePrefix("fd01::7/64"), PreferredUntil: at(107), ValidUntil: at(108)}
	must(t, f.m.SetSLAAC(f.now, first))
	must(t, f.m.SetSLAAC(f.now, second))
	if !slices.Equal(f.owned, []netip.Prefix{second.Address}) {
		t.Fatal(f.owned)
	}
	f.next(t)
	if f.m.SLAAC() != second || len(f.changes) != 1 || f.m.Leases().SLAAC != second {
		t.Fatal(f.changes)
	}
	used, err := f.m.Neighbor(f.now, pkt.Neighbor{Sender: second.Address.Addr()})
	must(t, err)
	if !used || len(f.owned) != 0 || f.m.SLAAC().Address.IsValid() {
		t.Fatal(f.owned)
	}
	// A lease expiring before the quiet interval ends must never be published.
	l := &pkt.Lease{Addr: v4, Server: netip.MustParseAddr("192.0.2.1"), Acquired: f.now, Time: time.Second / 2}
	must(t, f.m.DHCP(f.now, l))
	f.next(t)
	if len(f.owned) != 0 || f.changes[len(f.changes)-1].DHCP != nil {
		t.Fatal(f.owned)
	}
}

func TestMonitorChangeFailureReleasesOwnership(t *testing.T) {
	f := newMonitor(t)
	f.m.cfg.OnChange = func(Leases) error { return errFault }
	l := &pkt.Lease{Addr: v4, Server: netip.MustParseAddr("192.0.2.1")}
	must(t, f.m.DHCP(f.now, l))
	if err := f.m.Advance(f.now.Add(time.Second)); !errors.Is(err, errFault) {
		t.Fatal(err)
	}
	if len(f.owned) != 0 || !slices.Equal(f.finishes, []pkt.LeaseEnd{pkt.LeaseRelease}) {
		t.Fatal(f.owned, f.finishes)
	}
	if err := f.m.DHCP(f.now, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestMonitorValidation(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.1")
	router := netip.MustParseAddr("fe80::1")
	base := Config{Port: new(port), MAC: pkt.MAC{2, 1}}
	for _, c := range []Config{
		{MAC: base.MAC}, {Port: base.Port}, {Port: base.Port, MAC: pkt.MAC{1}},
		{Port: base.Port, MAC: base.MAC, Probes: ProbeConfig{Count: -1}},
		{Port: base.Port, MAC: base.MAC, Static: []netip.Prefix{v4, v4}},
		{Port: base.Port, MAC: base.MAC, Static: []netip.Prefix{netip.MustParsePrefix("192.0.2.255/24")}},
		{Port: base.Port, MAC: base.MAC, Static: []netip.Prefix{v6}, Initial: Leases{SLAAC: SLAAC{Address: v6, Router: router}}},
		{Port: base.Port, MAC: base.MAC, Initial: Leases{SLAAC: SLAAC{Address: v4, Router: router}}},
		{Port: base.Port, MAC: base.MAC, Initial: Leases{SLAAC: SLAAC{Address: v6, Router: v6.Addr()}}},
		{Port: base.Port, MAC: base.MAC, Initial: Leases{SLAAC: SLAAC{Address: v6, Router: router, PreferredUntil: at(11), ValidUntil: at(10)}}},
		{Port: base.Port, MAC: base.MAC, Initial: Leases{DHCP: &pkt.Lease{Addr: v4, Server: v4.Addr()}}},
	} {
		if _, err := New(at(100), c); !errors.Is(err, ErrInvalid) {
			t.Fatal(c, err)
		}
	}
	f := newMonitor(t, v6)
	for _, l := range []*pkt.Lease{
		{Addr: v4, Server: server, Router: netip.MustParseAddr("fe80::1")},
		{Addr: v4, Server: server, Router: netip.MustParseAddr("198.51.100.1")},
		{Addr: v4, Server: server, DNS: []netip.Addr{v6.Addr()}},
		{Addr: v4, Server: server, Time: -1},
		{Addr: v6, Server: server},
	} {
		if err := f.m.DHCP(f.now, l); !errors.Is(err, ErrInvalid) {
			t.Fatal(l, err)
		}
	}
	if err := f.m.SetSLAAC(f.now, SLAAC{Address: v6, Router: router}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// An expired selection is only withdrawn, even beside a static address.
	if err := f.m.SetSLAAC(f.now, SLAAC{Address: v6, Router: router, PreferredUntil: at(99), ValidUntil: at(99)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Neighbor(f.now, pkt.Neighbor{Sender: v6.Addr()}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}

// A reservation that fails even without the candidate closes the monitor.
func TestReservationFailureCloses(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.1")
	ra := SLAAC{Address: v6, Router: netip.MustParseAddr("fe80::1")}
	// The static address of the other family keeps every reservation nonempty.
	for name, c := range map[string]struct {
		static netip.Prefix
		step   func(f *monitorFixture) error
	}{
		"dhcp":  {v6, func(f *monitorFixture) error { return f.m.DHCP(f.now, &pkt.Lease{Addr: v4, Server: server}) }},
		"slaac": {v4, func(f *monitorFixture) error { return f.m.SetSLAAC(f.now, ra) }},
		"neighbor": {v6, func(f *monitorFixture) error {
			f.refuse = false
			must(t, f.m.DHCP(f.now, &pkt.Lease{Addr: v4, Server: server}))
			f.refuse = true
			_, err := f.m.Neighbor(f.now, pkt.Neighbor{Sender: v4.Addr()})
			return err
		}},
	} {
		f := newMonitor(t, c.static)
		f.refuse = true
		if err := c.step(f); !errors.Is(err, ErrConflict) {
			t.Fatal(name, err)
		}
		if err := f.m.Advance(f.now); !errors.Is(err, net.ErrClosed) || len(f.owned) != 0 {
			t.Fatal(name, err, f.owned)
		}
	}
}
