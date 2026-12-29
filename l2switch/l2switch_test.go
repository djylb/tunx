package l2switch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
)

var (
	macA   = pkt.MAC{0xfe, 0, 0, 0, 0, 0xa}
	macB   = pkt.MAC{0xfe, 0, 0, 0, 0, 0xb}
	macC   = pkt.MAC{0xfe, 0, 0, 0, 0, 0xc}
	macLAN = pkt.MAC{0x02, 0, 0, 0, 0, 0x1}
)

// dgram is one end of an in-memory datagram pair; Write never blocks
// (a full peer drops) and fails once either end is closed.
type dgram struct {
	in     chan []byte
	done   chan struct{}
	once   sync.Once
	peer   *dgram
	tooBig int // Write refuses larger datagrams with tunx.ErrTooBig; 0: none
}

func dgramPair() (*dgram, *dgram) {
	a := &dgram{in: make(chan []byte, 64), done: make(chan struct{})}
	b := &dgram{in: make(chan []byte, 64), done: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (d *dgram) Read(b []byte) (int, error) {
	select {
	case <-d.done:
		return 0, net.ErrClosed
	case p := <-d.in:
		return copy(b, p), nil
	}
}

func (d *dgram) Write(b []byte) (int, error) {
	if d.tooBig > 0 && len(b) > d.tooBig {
		return 0, fmt.Errorf("limit %d: %w", d.tooBig, tunx.ErrTooBig)
	}
	select {
	case <-d.done:
		return 0, net.ErrClosed
	case <-d.peer.done:
		return 0, net.ErrClosed
	case d.peer.in <- bytes.Clone(b):
	default:
	}
	return len(b), nil
}

func (d *dgram) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}
func (*dgram) LocalAddr() net.Addr                { return nil }
func (*dgram) RemoteAddr() net.Addr               { return nil }
func (*dgram) SetDeadline(_ time.Time) error      { return nil }
func (*dgram) SetReadDeadline(_ time.Time) error  { return nil }
func (*dgram) SetWriteDeadline(_ time.Time) error { return nil }

// The tests run in synctest bubbles: synctest.Wait returns once every
// goroutine of the switch is durably blocked, so whatever a frame causes
// has happened and an empty channel means nothing will arrive.

func (d *dgram) next(t *testing.T) []byte {
	t.Helper()
	synctest.Wait()
	select {
	case p := <-d.in:
		return p
	default:
		t.Fatal("nothing arrived")
		return nil
	}
}

func (d *dgram) none(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case p := <-d.in:
		t.Fatalf("unexpected %x", p[:min(len(p), 20)])
	default:
	}
}

func settled(t *testing.T, ok func() bool) {
	t.Helper()
	synctest.Wait()
	if !ok() {
		t.Fatal("condition not reached")
	}
}

// port is a fake LAN port; lan is its LAN end.
type port struct {
	lan, near *dgram
	m         pkt.MAC
	closed    atomic.Bool
	gate      *closeGate
}

type closeGate struct {
	entered chan struct{} // closed when Close is entered
	release chan struct{} // Close proceeds once this is closed
}

func newPort(m pkt.MAC) *port {
	near, lan := dgramPair()
	return &port{m: m, lan: lan, near: near}
}

func (p *port) Read(b []byte) (int, error)  { return p.near.Read(b) }
func (p *port) Write(b []byte) (int, error) { return p.near.Write(b) }
func (*port) MTU() int                      { return 1500 }
func (*port) Layer() tunx.Layer             { return tunx.L2 }
func (p *port) MAC() net.HardwareAddr       { return p.m[:] }
func (p *port) Close() error {
	if g := p.gate; g != nil {
		close(g.entered)
		<-g.release
	}
	p.closed.Store(true)
	return p.near.Close()
}

// attacher is a bridge (shared) or macvlan-like (per MAC) attacher.
type attacher struct {
	shared bool
	mu     sync.Mutex
	ports  map[pkt.MAC]*port
	one    *port
}

func (a *attacher) Kind() tunx.Attach {
	if a.shared {
		return tunx.AttachBridge
	}
	return tunx.AttachMACVLAN
}
func (*attacher) Detect() error     { return nil }
func (*attacher) MTU() (int, error) { return 1500, nil }
func (a *attacher) Shared() bool    { return a.shared }
func (*attacher) Close() error      { return nil }
func (a *attacher) Open(hw net.HardwareAddr) (tunx.Device, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.shared {
		if a.one == nil {
			a.one = newPort(macLAN)
		}
		return a.one, nil
	}
	if a.ports == nil {
		a.ports = map[pkt.MAC]*port{}
	}
	p := newPort(pkt.MAC(hw))
	a.ports[pkt.MAC(hw)] = p
	return p, nil
}

func (a *attacher) port(m pkt.MAC) *port {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.shared {
		return a.one
	}
	return a.ports[m]
}

// view is a policy over host addresses (self) and excluded ones (deny).
type view struct {
	mu         sync.Mutex
	self, deny []netip.Addr
	denySelf   bool
	denyUDP    uint16 // a port excluded for UDP only; 0: none
}

func (v *view) View() (View, bool) { return v, true }

func (v *view) isSelf(a netip.Addr) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Contains(v.self, a.Unmap())
}

func (v *view) Denies(a netip.Addr, port uint16, proto uint8) bool {
	v.mu.Lock()
	denied := slices.Contains(v.deny, a.Unmap()) || v.denyUDP != 0 && proto == pkt.ProtoUDP && port == v.denyUDP
	denySelf := v.denySelf
	v.mu.Unlock()
	return denied || denySelf && v.isSelf(a)
}

func (v *view) Allows(a netip.Addr, port uint16, proto uint8) bool {
	return !v.isSelf(a) && !v.Denies(a, port, proto)
}

func (v *view) BlocksControl(a netip.Addr, port uint16, proto uint8) bool {
	return v.isSelf(a) || v.Denies(a, port, proto)
}

type rig struct {
	t   *testing.T
	sw  *Switch
	at  *attacher
	clk *timeshim.Fake
}

func newRig(t *testing.T, c Config, shared bool) *rig {
	t.Helper()
	sc := lifecycle.New(context.Background(), lifecycle.Isolate(func(error) {}))
	t.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	at := &attacher{shared: shared}
	clk := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	if c.Attacher == nil {
		c.Attacher = at
	}
	c.Clock = clk
	sw := New(c)
	if err := sw.Start(sc); err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, sw: sw, at: at, clk: clk}
}

func mtu1500() int { return 1500 }

// channel attaches and serves a channel of owner in group; it returns the
// access end and the Serve result.
func (r *rig) channel(owner, group int64, peer bool, maxMACs int) (*dgram, chan error) {
	near, far := dgramPair()
	ep := &Endpoint{Owner: owner, Group: group, Peer: peer, MaxMACs: maxMACs, Conn: near, MTU: mtu1500}
	release, err := r.sw.Attach(ep)
	if err != nil {
		r.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.sw.Serve(ep); release() }()
	r.t.Cleanup(func() { _ = near.Close() })
	return far, done
}

func bcast(src pkt.MAC) []byte { return pkt.EthFrame(pkt.BroadcastMAC, src, 0x88b5, []byte("hello")) }
func uni(dst, src pkt.MAC) []byte {
	return pkt.EthFrame(dst, src, 0x88b5, []byte("unicast"))
}

func TestBroadcastPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPort(macLAN)
		r := newRig(t, Config{OpenBroadcast: func() (tunx.Device, error) { return p, nil }}, false)
		a, _ := r.channel(1, 5, false, 0)
		_, _ = a.Write(bcast(macA))
		synctest.Wait()
		_, _ = p.lan.Write(uni(macA, macLAN))
		_, _ = p.lan.Write(bcast(macLAN))
		if !bytes.Equal(a.next(t), bcast(macLAN)) {
			t.Fatal("unexpected frame from broadcast port")
		}
		a.none(t)
	})
}

// Isolation by default, LAN delivery by MAC, unknown unicast to nobody;
// with Peer, channels of one group switch between each other.
func TestIsolationAndPeer(t *testing.T) { synctest.Test(t, testIsolationAndPeer) }

func testIsolationAndPeer(t *testing.T) {
	for _, peer := range []bool{false, true} {
		r := newRig(t, Config{MaxMACs: -1}, true)
		a, _ := r.channel(1, 5, peer, 0)
		b, _ := r.channel(2, 5, peer, 0)
		lan := r.at.port(macLAN).lan
		_, _ = a.Write(bcast(macA))
		if got := lan.next(t); !bytes.Equal(got, bcast(macA)) {
			t.Fatal("broadcast not on the LAN")
		}
		_, _ = b.Write(bcast(macB))
		lan.next(t)
		if peer {
			if !bytes.Equal(b.next(t), bcast(macA)) || !bytes.Equal(a.next(t), bcast(macB)) {
				t.Fatal("peer broadcast")
			}
		}
		a.none(t)
		b.none(t)
		_, _ = a.Write(uni(macB, macA))
		if peer {
			if !bytes.Equal(b.next(t), uni(macB, macA)) {
				t.Fatal("peer unicast")
			}
			lan.none(t)
		} else {
			lan.next(t)
			b.none(t)
		}
		_, _ = lan.Write(bcast(macLAN))
		a.next(t)
		b.next(t)
		_, _ = lan.Write(uni(macA, macLAN))
		a.next(t)
		b.none(t)
		_, _ = lan.Write(uni(macC, macLAN))
		a.none(t)
		b.none(t)
		if st := r.sw.Stats(); st.Unknown != 1 || st.Channels != 2 {
			t.Fatalf("stats %+v", st)
		}
		// Link-local groups never pass; a channel's MAC from the LAN is a loop.
		_, _ = a.Write(uni(pkt.MAC{0x01, 0x80, 0xc2, 0, 0, 0}, macA))
		_, _ = lan.Write(bcast(macA))
		lan.none(t)
		a.none(t)
		if st := r.sw.Stats(); st.Filtered != 1 || st.Loop != 1 {
			t.Fatalf("filtered %d loop %d", st.Filtered, st.Loop)
		}
	}
}

// Per-channel cap = min(owner, local), local 0 = 1, negative unlimited;
// full: new MACs dropped, old kept; the total evicts the oldest entry idle
// ≥ EvictIdle.
func TestMACLimits(t *testing.T) { synctest.Test(t, testMACLimits) }

func testMACLimits(t *testing.T) {
	try := func(local, owner, n int) uint64 {
		r := newRig(t, Config{MaxMACs: local}, true)
		a, _ := r.channel(1, 5, false, owner)
		for i := range n {
			_, _ = a.Write(bcast(pkt.MAC{0xfe, 1, 0, 0, 0, byte(i)}))
		}
		settled(t, func() bool { st := r.sw.Stats(); return st.MACs+int(st.MACLimit) == n })
		return r.sw.Stats().MACLimit
	}
	for _, c := range []struct{ local, owner, n, want int }{{0, 0, 3, 2}, {3, 2, 3, 1}, {-1, 0, 5, 0}, {-1, 4, 5, 1}} {
		if got := try(c.local, c.owner, c.n); got != uint64(c.want) {
			t.Errorf("local %d owner %d: %d dropped, want %d", c.local, c.owner, got, c.want)
		}
	}
	r := newRig(t, Config{MaxMACs: -1, MACsTotal: 2}, true)
	a, _ := r.channel(1, 5, false, 0)
	_, _ = a.Write(bcast(macA))
	_, _ = a.Write(bcast(macB))
	settled(t, func() bool { return r.sw.Stats().MACs == 2 })
	_, _ = a.Write(bcast(macC))
	settled(t, func() bool { return r.sw.Stats().MACLimit == 1 })
	r.clk.Advance(EvictIdle + time.Second)
	_, _ = a.Write(bcast(macC))
	settled(t, func() bool { st := r.sw.Stats(); return st.MACs == 2 && st.MACLimit == 1 })
}

// Entries belong to the owner: its new channel takes them over at once
// (the old one ends ErrReplaced); another owner waits for aging, counted;
// a MAC seen on the LAN cannot appear from a channel.
func TestTakeover(t *testing.T) { synctest.Test(t, testTakeover) }

func testTakeover(t *testing.T) {
	r := newRig(t, Config{MaxMACs: 2}, true)
	lan := r.at.port(macLAN).lan
	a1, done1 := r.channel(1, 5, false, 0)
	_, _ = a1.Write(bcast(macA))
	lan.next(t)
	a2, _ := r.channel(1, 5, false, 0)
	if err := <-done1; !errors.Is(err, ErrReplaced) {
		t.Fatalf("old channel: %v", err)
	}
	_, _ = lan.Write(uni(macA, macLAN))
	if !bytes.Equal(a2.next(t), uni(macA, macLAN)) {
		t.Fatal("not taken over")
	}
	o, _ := r.channel(3, 5, false, 0)
	_, _ = o.Write(bcast(macA))
	lan.none(t)
	if st := r.sw.Stats(); st.Conflict != 1 || st.Replaced != 1 {
		t.Fatalf("stats %+v", st)
	}
	_, _ = lan.Write(bcast(macC))
	a2.next(t)
	o.next(t)
	_, _ = o.Write(bcast(macC))
	settled(t, func() bool { return r.sw.Stats().Loop == 1 })
	r.clk.Advance(MACAge)
	r.sw.Sweep()
	_, _ = o.Write(bcast(macA))
	lan.next(t)
	_, _ = lan.Write(uni(macA, macLAN))
	o.next(t)
	a2.none(t)
}

func TestAttachValidates(t *testing.T) { synctest.Test(t, testAttachValidates) }

func testAttachValidates(t *testing.T) {
	r := newRig(t, Config{}, true)
	near, far := net.Pipe()
	defer func() { _ = near.Close(); _ = far.Close() }()
	for _, ep := range []*Endpoint{{Conn: near}, {Owner: 1}} {
		if _, err := r.sw.Attach(ep); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("Attach(%+v) = %v", ep, err)
		}
	}
}

// Per-MAC attachers: a port per access MAC, created on learning and
// removed on aging; frames leave on the source MAC's port; a broadcast
// every port receives reaches the channel once.
func TestPerMAC(t *testing.T) { synctest.Test(t, testPerMAC) }

func testPerMAC(t *testing.T) {
	r := newRig(t, Config{MaxMACs: 2}, false)
	a, _ := r.channel(1, 5, false, 0)
	_, _ = a.Write(bcast(macA))
	settled(t, func() bool { return r.at.port(macA) != nil })
	pa := r.at.port(macA)
	pa.lan.next(t)
	_, _ = a.Write(bcast(macB))
	settled(t, func() bool { return r.at.port(macB) != nil })
	pb := r.at.port(macB)
	pb.lan.next(t)
	_, _ = pa.lan.Write(bcast(macLAN))
	_, _ = pb.lan.Write(bcast(macLAN))
	a.next(t)
	a.none(t)
	_, _ = pb.lan.Write(uni(macB, macLAN))
	a.next(t)
	r.clk.Advance(MACAge)
	r.sw.Sweep()
	if !pa.closed.Load() || !pb.closed.Load() || r.sw.Stats().MACs != 0 {
		t.Fatal("ports not removed on aging")
	}
}

// Sweep is a barrier: when it returns, every entry aged out so far has its
// port closed, even when the periodic sweep removed them first and is still
// closing.
func TestSweepBarrier(t *testing.T) { synctest.Test(t, testSweepBarrier) }

func testSweepBarrier(t *testing.T) {
	r := newRig(t, Config{MaxMACs: 2}, false)
	a, _ := r.channel(1, 5, false, 0)
	_, _ = a.Write(bcast(macA))
	settled(t, func() bool { return r.at.port(macA) != nil })
	pa := r.at.port(macA)
	pa.lan.next(t)
	g := &closeGate{entered: make(chan struct{}), release: make(chan struct{})}
	pa.gate = g
	var once sync.Once
	releaseGate := func() { once.Do(func() { close(g.release) }) }
	t.Cleanup(releaseGate)
	if err := r.clk.WaitDeadline(t.Context(), r.clk.Now().Add(sweepTick)); err != nil {
		t.Fatal(err)
	}
	r.clk.Advance(MACAge) // the periodic sweep ages the entry out and blocks in Close
	<-g.entered
	done := make(chan struct{})
	go func() { r.sw.Sweep(); close(done) }()
	synctest.Wait()
	select {
	case <-done:
		t.Fatal("Sweep returned while an aged-out port was still closing")
	default:
	}
	releaseGate()
	<-done
	if !pa.closed.Load() || r.sw.Stats().MACs != 0 {
		t.Fatal("port not closed after Sweep")
	}
}

// Broadcast limits per channel and direction, control and other classes apart.
func TestBroadcastLimit(t *testing.T) { synctest.Test(t, testBroadcastLimit) }

func testBroadcastLimit(t *testing.T) {
	r := newRig(t, Config{MaxMACs: 1, BcastPPS: 2}, true)
	a, _ := r.channel(1, 5, false, 0)
	lan := r.at.port(macLAN).lan
	for range 3 {
		_, _ = a.Write(bcast(macA))
	}
	_, _ = a.Write(pkt.GratuitousARP(macA, netip.MustParseAddr("10.0.0.9")))
	settled(t, func() bool { st := r.sw.Stats(); return st.Bcast == 1 && st.Frames == 3 })
	for range 3 {
		lan.next(t)
	}
	r.clk.Advance(time.Second)
	_, _ = a.Write(bcast(macA))
	lan.next(t)
}

type sendStats struct{ v SendStats }

func (s sendStats) SendStats() SendStats { return s.v }

// A frame above the channel's MTU is dropped (TooBig); one its Conn refuses
// with tunx.ErrTooBig is counted as Dropped; Stats sums the channels' sends.
func TestTooBig(t *testing.T) { synctest.Test(t, testTooBig) }

func testTooBig(t *testing.T) {
	r := newRig(t, Config{MaxMACs: -1}, true)
	near, far := dgramPair()
	near.tooBig = 1000
	ep := &Endpoint{Owner: 1, Conn: near, MTU: mtu1500, Stats: sendStats{SendStats{Sent: 3, TooBig: 1}}}
	release, err := r.sw.Attach(ep)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	go func() { _ = r.sw.Serve(ep) }()
	defer func() { _ = near.Close() }()
	lan := r.at.port(macLAN).lan
	_, _ = far.Write(bcast(macA))
	lan.next(t)
	_, _ = far.Write(pkt.EthFrame(pkt.BroadcastMAC, macA, 0x88b5, make([]byte, 1501)))
	_, _ = lan.Write(pkt.EthFrame(macA, macLAN, 0x88b5, make([]byte, 1200)))
	_, _ = lan.Write(pkt.EthFrame(macA, macLAN, 0x88b5, make([]byte, 1600)))
	settled(t, func() bool { st := r.sw.Stats(); return st.TooBig == 2 && st.PathTooBig == 1 })
	if st := r.sw.Stats(); st.Sends != (SendStats{Sent: 3, TooBig: 1}) {
		t.Fatalf("sends %+v", st.Sends)
	}
	far.none(t)
}

// The policy sees every decoded address: host addresses and exclusions
// block both data and neighbor frames; transport exclusions keep ARP.
func TestPolicy(t *testing.T) { synctest.Test(t, testPolicy) }

func testPolicy(t *testing.T) {
	self := netip.MustParseAddr("192.168.10.1")
	visitor := netip.MustParseAddr("192.168.10.2")
	peer := netip.MustParseAddr("192.168.10.3")
	denied := netip.MustParseAddr("203.0.113.12")
	v := &view{self: []netip.Addr{self}, deny: []netip.Addr{denied}}
	sw := New(Config{Policy: v})
	for _, c := range []struct {
		src, dst netip.Addr
		want     bool
	}{{visitor, peer, true}, {visitor, self, false}, {self, visitor, false}, {visitor, denied, false}} {
		for _, b := range [][]byte{pkt.NeighborQuery(macA, c.src, c.dst), pkt.UDP4Frame(macB, macA, c.src, c.dst, 1234, 80, nil)} {
			f, _ := pkt.ParseFrame(b)
			if sw.frameAllowed(b, f, nil, netip.Addr{}) != c.want {
				t.Errorf("EtherType %x from %s to %s, want %t", f.EtherType, c.src, c.dst, c.want)
			}
		}
	}
	v = &view{denyUDP: 53}
	sw = New(Config{Policy: v})
	udp := func(port uint16) []byte { return pkt.UDP4Frame(macB, macA, visitor, peer, 1234, port, nil) }
	fragment := udp(53)
	binary.BigEndian.PutUint16(fragment[pkt.EthHeader+6:], 1) // non-first fragment
	binary.BigEndian.PutUint16(fragment[pkt.EthHeader+10:], 0)
	binary.BigEndian.PutUint16(fragment[pkt.EthHeader+10:], pkt.Checksum(fragment[pkt.EthHeader:pkt.EthHeader+20], 0))
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{{"UDP 53", udp(53), false}, {"UDP 54", udp(54), true}, {"fragment", fragment, false}, {"ARP", pkt.NeighborQuery(macA, visitor, peer), true}} {
		f, _ := pkt.ParseFrame(c.b)
		if sw.frameAllowed(c.b, f, nil, netip.Addr{}) != c.want {
			t.Errorf("%s: want allow=%v", c.name, c.want)
		}
	}
	if New(Config{Policy: notReady{}}).frameAllowed(udp(54), pkt.Frame{}, nil, netip.Addr{}) {
		t.Fatal("a policy without a view allowed a frame")
	}
}

type notReady struct{}

func (notReady) View() (View, bool) { return nil, false }

type hostOutput struct {
	io.ReadCloser
	mu    sync.Mutex
	addrs []netip.Addr
}

func (*hostOutput) MAC() net.HardwareAddr           { return macLAN[:] }
func (*hostOutput) Index() int                      { return 1 }
func (*hostOutput) Check() error                    { return nil }
func (*hostOutput) Router([6]byte, netip.Addr) bool { return false }
func (h *hostOutput) set(addrs ...netip.Addr)       { h.mu.Lock(); h.addrs = addrs; h.mu.Unlock() }
func (h *hostOutput) Owns(m [6]byte, ip netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return m == macLAN && slices.Contains(h.addrs, ip)
}

type hostAttacher struct {
	*attacher
	host *hostOutput
}

func (a hostAttacher) OpenHostOutput() (tunx.HostOutput, error) { return a.host, nil }

func routerFrame(src netip.Addr) []byte {
	body := make([]byte, 16)
	body[0] = 134
	binary.BigEndian.PutUint16(body[6:], 600)
	binary.BigEndian.PutUint16(body[2:], pkt.Checksum(body, pkt.Pseudo6(src, pkt.AllNodes, pkt.ProtoICMPv6, len(body))))
	ip := pkt.IPv6Packet(src, pkt.AllNodes, pkt.ProtoICMPv6, body)
	ip[7] = 255
	return pkt.EthFrame(pkt.AllNodesMAC, macLAN, pkt.EtherIPv6, ip)
}

func serviceFrames(server4, server6 netip.Addr) [][]byte {
	// BOOTP with the Ethernet client address, magic cookie and DHCP ACK.
	bootp := make([]byte, 240, 244)
	bootp[0], bootp[1], bootp[2] = 2, 1, 6
	copy(bootp[28:34], macA[:])
	copy(bootp[236:], []byte{99, 130, 83, 99})
	v4 := pkt.UDP4Frame(pkt.BroadcastMAC, macLAN, server4, netip.MustParseAddr("255.255.255.255"), 67, 68, append(bootp, 53, 1, pkt.DHCPAck, 255))
	client := netip.MustParseAddr("fe80::2")
	// DHCPv6 REPLY, transaction ID and a DUID-LL.
	udp := []byte{0x02, 0x23, 0x02, 0x22, 0, 26, 0, 0, 7, 0, 0, 1, 0, 2, 0, 10, 0, 3, 0, 1}
	udp = append(udp, macLAN[:]...)
	binary.BigEndian.PutUint16(udp[6:], pkt.Checksum(udp, pkt.Pseudo6(server6, client, pkt.ProtoUDP, len(udp))))
	v6 := pkt.EthFrame(macA, macLAN, pkt.EtherIPv6, pkt.IPv6Packet(server6, client, pkt.ProtoUDP, udp))
	return [][]byte{routerFrame(server6), pkt.NeighborQuery(macLAN, server6, client), pkt.UnsolicitedNA(macLAN, server6), v4, v6}
}

func renewalFrame(dst pkt.MAC, client, server netip.Addr) []byte {
	boot := make([]byte, 244)
	boot[0], boot[1], boot[2] = 1, 1, 6
	a4 := client.As4()
	copy(boot[12:16], a4[:])
	copy(boot[28:34], macA[:])
	copy(boot[236:], []byte{99, 130, 83, 99})
	copy(boot[240:], []byte{53, 1, pkt.DHCPRequest, 255})
	return pkt.UDP4Frame(dst, macA, client, server, 68, 67, boot)
}

// The host's own LAN services reach the channels only from the host output
// with a verified source; requests to them go only to the physical LAN.
func TestHostServices(t *testing.T) { synctest.Test(t, testHostServices) }

func testHostServices(t *testing.T) {
	self4, self6 := netip.MustParseAddr("192.168.17.1"), netip.MustParseAddr("fe80::1")
	lan4, lan6 := netip.MustParseAddr("192.168.17.3"), netip.MustParseAddr("fe80::3")
	hostPort, output := dgramPair()
	host := &hostOutput{ReadCloser: hostPort, addrs: []netip.Addr{self4, self6}}
	at := hostAttacher{attacher: &attacher{shared: true}, host: host}
	v := &view{self: []netip.Addr{self4, self6}}
	sw := New(Config{Clock: timeshim.NewFake(time.Unix(1_700_000_000, 0)), Guard: true, Policy: v, Attacher: at})
	sc := lifecycle.New(t.Context(), lifecycle.Isolate(func(error) {}))
	defer func() { sc.Close(nil); <-sc.Finished() }()
	if err := sw.Start(sc); err != nil {
		t.Fatal(err)
	}
	lan := at.port(macLAN).lan
	near, far := dgramPair()
	ep := &Endpoint{Owner: 1, Peer: true, Conn: near}
	release, err := sw.Attach(ep)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	sw.mu.Lock()
	sw.bindMAC(ep, macKey{MAC: macA}, sw.clock.Now(), nil)
	sw.mu.Unlock()
	send := func(b []byte, port *dgram, want bool) {
		t.Helper()
		if _, err := port.Write(b); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case got := <-far.in:
			if !want || !bytes.Equal(b, got) {
				t.Fatalf("unexpected delivery %x", got)
			}
		default:
			if want {
				t.Fatalf("missing frame %x", b)
			}
		}
	}
	local := serviceFrames(self4, self6)
	for _, b := range local {
		send(b, output, true)
		send(b, lan, false)  // LAN input, no kernel proof of origin
		host.set(lan4, lan6) // another interface holds the source
		send(b, output, false)
		host.set(self4, self6)
		spoof := bytes.Clone(b)
		copy(spoof[6:12], macB[:])
		send(spoof, output, false)
	}
	for _, b := range serviceFrames(lan4, lan6) {
		send(b, lan, true) // independent LAN service
	}
	// Only an actual DHCP renewal or directed NS to an observed service
	// address on this interface may reach the local host.
	renew := renewalFrame(macLAN, lan4, self4)
	ns := pkt.NeighborQuery(macA, lan6, self6)
	for _, b := range [][]byte{renew, ns} {
		f, _ := pkt.ParseFrame(b)
		if !sw.frameAllowed(b, f, nil, sw.serviceRecipient(b, f)) || sw.frameAllowed(b, f, nil, netip.Addr{}) {
			t.Fatal("authorized service request on wrong path")
		}
		host.set(lan4, lan6)
		if sw.frameAllowed(b, f, nil, sw.serviceRecipient(b, f)) {
			t.Fatal("request escaped to a different interface")
		}
		host.set(self4, self6)
	}
	other, peer := dgramPair()
	closePeer, err := sw.Attach(&Endpoint{Owner: 2, Peer: true, Conn: other})
	if err != nil {
		t.Fatal(err)
	}
	defer closePeer()
	for _, frame := range [][]byte{renew, ns} {
		sw.fromChannel(ep, frame)
		synctest.Wait()
		select {
		case out := <-lan.in:
			if !bytes.Equal(out, frame) {
				t.Fatal("wrong frame on member port")
			}
		default:
			t.Fatal("request missed its physical LAN")
		}
		select {
		case <-peer.in:
			t.Fatal("host service request leaked to another peer")
		default:
		}
	}
	malformed := pkt.UDP4Frame(macLAN, macA, lan4, self4, 68, 67, []byte("not DHCP"))
	f, _ := pkt.ParseFrame(malformed)
	if sw.frameAllowed(malformed, f, nil, sw.serviceRecipient(malformed, f)) {
		t.Fatal("arbitrary UDP payload escaped host isolation")
	}
	send(pkt.UDP4Frame(macA, macLAN, self4, lan4, 67, 68, []byte("not BOOTP")), output, false)
	send(pkt.UDP4Frame(macA, macLAN, self4, lan4, 1234, 80, nil), output, false)
	badRA := bytes.Clone(local[0])
	badRA[pkt.EthHeader+7]--
	send(badRA, output, false)
	control := netip.MustParseAddr("2001:db8::9")
	v.mu.Lock()
	v.self = append(v.self, control)
	v.mu.Unlock()
	send(pkt.NeighborQuery(macLAN, self6, control), output, false) // NS still cannot target a management address
	v.mu.Lock()
	v.denySelf = true
	v.mu.Unlock()
	for _, b := range local {
		send(b, output, false)
	}
	v.mu.Lock()
	v.denySelf = false
	v.mu.Unlock()
	for _, idx := range []int{0, 3, 4} {
		before := sw.Stats().Guarded
		sw.fromChannel(ep, serviceFrames(lan4, lan6)[idx])
		if st := sw.Stats(); st.Guarded != before+1 || st.MACs != 1 {
			t.Fatal("access-side server message escaped directional guard")
		}
	}
}

// discard is a LAN port or channel that accepts every write.
type discard struct{ net.Conn }

func (discard) Write(b []byte) (int, error) { return len(b), nil }
func (discard) Read([]byte) (int, error)    { return 0, io.EOF }
func (discard) Close() error                { return nil }
func (discard) MTU() int                    { return 1500 }
func (discard) Layer() tunx.Layer           { return tunx.L2 }
func (discard) MAC() net.HardwareAddr       { return macLAN[:] }

type discardAttacher struct{}

func (discardAttacher) Kind() tunx.Attach                          { return tunx.AttachBridge }
func (discardAttacher) Detect() error                              { return nil }
func (discardAttacher) MTU() (int, error)                          { return 1500, nil }
func (discardAttacher) Close() error                               { return nil }
func (discardAttacher) Open(net.HardwareAddr) (tunx.Device, error) { return discard{}, nil }
func (discardAttacher) Shared() bool                               { return true }

func benchSwitch(b *testing.B, policy Policy) (*Switch, *Endpoint) {
	b.Helper()
	sc := lifecycle.New(context.Background(), lifecycle.Isolate(func(error) {}))
	b.Cleanup(func() { sc.Close(nil); <-sc.Finished() })
	sw := New(Config{Attacher: discardAttacher{}, Policy: policy, MaxMACs: -1, Guard: true, MSSClamp: true})
	if err := sw.Start(sc); err != nil {
		b.Fatal(err)
	}
	ep := &Endpoint{Owner: 1, Conn: discard{}, MTU: mtu1500}
	if _, err := sw.Attach(ep); err != nil {
		b.Fatal(err)
	}
	return sw, ep
}

// BenchmarkFromChannel switches unicast UDP frames from a channel to the LAN.
func BenchmarkFromChannel(b *testing.B) {
	for _, c := range []struct {
		name   string
		policy Policy
	}{{"open", nil}, {"policy", &view{self: []netip.Addr{netip.MustParseAddr("192.168.10.1")}}}} {
		b.Run(c.name, func(b *testing.B) {
			sw, ep := benchSwitch(b, c.policy)
			frame := pkt.UDP4Frame(macLAN, macA, netip.MustParseAddr("192.168.10.2"), netip.MustParseAddr("192.168.10.3"), 1234, 80, make([]byte, 1200))
			b.SetBytes(int64(len(frame)))
			b.ReportAllocs()
			for b.Loop() {
				sw.fromChannel(ep, frame)
			}
		})
	}
}

// BenchmarkFromLAN delivers unicast UDP frames from the LAN to a channel.
func BenchmarkFromLAN(b *testing.B) {
	sw, ep := benchSwitch(b, nil)
	sw.fromChannel(ep, bcast(macA)) // learn macA
	frame := pkt.UDP4Frame(macA, macLAN, netip.MustParseAddr("192.168.10.3"), netip.MustParseAddr("192.168.10.2"), 80, 1234, make([]byte, 1200))
	b.SetBytes(int64(len(frame)))
	b.ReportAllocs()
	for b.Loop() {
		sw.fromLAN(frame, nil, nil)
	}
}

type failAttacher struct {
	discardAttacher
	closed atomic.Bool
}

func (*failAttacher) Open(net.HardwareAddr) (tunx.Device, error) { return nil, errors.New("no port") }
func (a *failAttacher) Close() error                             { a.closed.Store(true); return nil }

// A failed Start releases the attacher and refuses channels.
func TestStartFailure(t *testing.T) { synctest.Test(t, testStartFailure) }

func testStartFailure(t *testing.T) {
	sc := lifecycle.New(context.Background(), lifecycle.Isolate(func(error) {}))
	defer func() { sc.Close(nil); <-sc.Finished() }()
	at := &failAttacher{}
	sw := New(Config{Attacher: at})
	if err := sw.Start(sc); err == nil {
		t.Fatal("Start succeeded without a port")
	}
	near, far := dgramPair()
	defer func() { _ = near.Close(); _ = far.Close() }()
	if _, err := sw.Attach(&Endpoint{Owner: 1, Conn: near}); !errors.Is(err, net.ErrClosed) || !at.closed.Load() {
		t.Fatalf("Attach after failed Start = %v, attacher closed %t", err, at.closed.Load())
	}
}

// The table and owner lists keep the orders a full scan would find: the
// least recently seen entry first, each owner's oldest (lowest MAC among
// equally old) first.
func TestEntryOrder(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	s := New(Config{Attacher: &attacher{shared: true}, MaxMACs: -1, Clock: clk})
	s.shared, _ = s.c.Attacher.Open(nil)
	for o := int64(1); o <= 3; o++ {
		s.eps[o] = &Endpoint{Owner: o, Conn: discard{}}
	}
	check := func(step int) {
		var oldest *macEntry
		primary := map[int64]*macEntry{}
		n := 0
		for _, e := range s.macs {
			if oldest == nil || e.seen.Before(oldest.seen) {
				oldest = e
			}
			if p := primary[e.owner]; p == nil || before(e, p) {
				primary[e.owner] = e
			}
		}
		if oldest != nil && !s.lru.head.seen.Equal(oldest.seen) || s.lru.n != len(s.macs) {
			t.Fatalf("step %d: table list out of order", step)
		}
		for e := s.lru.head; e != nil && e.next != nil; e = e.next {
			if e.next.seen.Before(e.seen) {
				t.Fatalf("step %d: table list out of order", step)
			}
		}
		for o, p := range primary {
			l := s.owners[o]
			n += l.n
			if l.head != p {
				t.Fatalf("step %d: owner %d primary %v, want %v", step, o, l.head.mac, p.mac)
			}
		}
		if n != len(s.macs) || len(s.owners) != len(primary) {
			t.Fatalf("step %d: owner lists hold %d of %d", step, n, len(s.macs))
		}
	}
	// A fixed pseudo-random sequence: learn, refresh, remove, tick.
	x := uint32(1)
	for step := range 2000 {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		m := pkt.MAC{0xfe, 0, 0, 0, byte(x >> 8 % 4), byte(x >> 16 % 16)}
		switch x % 4 {
		case 0, 1:
			// Readers take the time before the lock: arrive late.
			s.learn(s.eps[int64(x>>4%3+1)], macKey{MAC: m}, clk.Now().Add(-time.Duration(x>>24%3)*time.Second))
		case 2:
			s.mu.Lock()
			s.removeLocked(macKey{MAC: m})
			s.mu.Unlock()
		default:
			clk.Advance(time.Duration(x>>20%3) * time.Second)
		}
		check(step)
	}
}

func TestVLANLearning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, Config{}, true)
		a, _ := r.channel(1, 5, true, 1)
		b, _ := r.channel(2, 5, true, 1)
		lan := r.at.port(macLAN).lan
		tag := func(id uint16, dst, src pkt.MAC) []byte {
			p := binary.BigEndian.AppendUint16(nil, id)
			return pkt.EthFrame(dst, src, pkt.EtherVLAN, append(p, 0x88, 0xb5, 1))
		}
		for _, row := range []struct {
			id  uint16
			end *dgram
		}{{20, a}, {30, b}} {
			_, _ = row.end.Write(tag(row.id, macLAN, macA))
			lan.next(t)
		}
		for _, row := range []struct {
			id  uint16
			end *dgram
		}{{20, a}, {30, b}} {
			msg := tag(row.id, macA, macLAN)
			_, _ = lan.Write(msg)
			if !bytes.Equal(row.end.next(t), msg) {
				t.Fatal("crossed VLANs")
			}
		}
		a.none(t)
		b.none(t)
		if s := r.sw.Stats(); s.Conflict != 0 || s.Loop != 0 || s.LANMACs != 2 {
			t.Fatalf("stats %+v", s)
		}
	})
}
