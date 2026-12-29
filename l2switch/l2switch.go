// Package l2switch is a learning Ethernet switch between one LAN attachment
// and many isolated access channels.
//
// Each channel belongs to an owner (an access credential, for example). The
// switch learns the source MACs of each owner's channel; LAN unicast goes
// only to the channel owning the destination MAC, unknown unicast to none,
// broadcast and multicast to every channel. Channels never reach each other
// unless they share a group whose endpoints set Peer. A MAC is on one side
// (LAN or channel) at a time; a MAC seen on the other side counts as a loop.
//
// The LAN side is a tunx.Attacher: a shared attacher (bridge) carries every
// MAC on one port; a per-MAC attacher (macvlan) gets a port per learned MAC,
// created on learning and closed when the entry ages out.
package l2switch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
	"github.com/djylb/tunx"
	"github.com/djylb/tunx/pkt"
)

// MACAge is how long a learned MAC entry or LAN sighting stays without
// traffic. When the table is full, the entry idle longest is evicted once
// it has been idle for EvictIdle.
const (
	MACAge    = 300 * time.Second
	EvictIdle = 30 * time.Second
	sweepTick = 30 * time.Second
)

// bufSize holds the largest datagram plus an Ethernet header and two VLAN tags.
const bufSize = 1<<16 + pkt.EthHeader + 2*pkt.VLANTag

// Errors of Attach and Serve.
var (
	// ErrReplaced ends Serve of a channel taken over by a newer channel
	// of the same owner.
	ErrReplaced = errors.New("l2switch: endpoint replaced")
	// ErrInvalidEndpoint rejects an endpoint without an owner or a Conn.
	ErrInvalidEndpoint = errors.New("l2switch: invalid endpoint")
)

// Policy decides which addresses frames may carry. Every decoded IP and
// neighbor address of a frame is checked against one View before the frame
// is learned or replicated; frames of other EtherTypes than IPv4, IPv6 and
// ARP pass, except VLAN-tagged ones.
type Policy interface {
	// View returns the current address view; ok false drops every frame.
	View() (v View, ok bool)
}

// View is one consistent address view of a Policy. proto is the IP
// protocol number (0 for neighbor messages); port is 0 unless proto is
// TCP or UDP.
//
// A frame passes when, for its source and destination: multicast
// addresses, and unspecified or link-local ones in link control frames,
// are not BlocksControl; other addresses are Allows. Neighbor messages
// (ARP, NDP) also need their sender and target not BlocksControl. Frames
// from a verified host service (see Config.Attacher) are exempt for the
// service's own address unless it Denies it, and a channel's request to
// such a service is exempt for the service address unless it Denies it.
type View interface {
	// Allows reports whether ordinary traffic may reach or come from a.
	Allows(a netip.Addr, port uint16, proto uint8) bool
	// Denies reports whether a is excluded even for a verified local
	// service, or as the target of a service request.
	Denies(a netip.Addr, port uint16, proto uint8) bool
	// BlocksControl reports whether link control traffic (neighbor
	// discovery, DHCP, multicast) involving a is blocked.
	BlocksControl(a netip.Addr, port uint16, proto uint8) bool
}

// Config configures a Switch.
type Config struct {
	// OpenBroadcast supplies the single LAN multicast reader when
	// unicast ports are created only after learning a MAC.
	OpenBroadcast func() (tunx.Device, error)
	// Attacher connects the switch to the LAN; required. When it also
	// implements tunx.HostOutputAttacher and Policy is set, the host's own
	// LAN services (DHCP, router advertisements, neighbor answers) are
	// observed on its host output and may reach the channels.
	Attacher tunx.Attacher
	// Policy gates the frames' addresses; nil passes every frame.
	Policy Policy
	// MaxMACs caps each channel's MACs: 0 means 1, negative unlimited. An
	// endpoint's own MaxMACs lowers it.
	MaxMACs int
	// MACsTotal caps the whole table; 0 or negative: unlimited.
	MACsTotal int
	// Guard drops frames a guest should not send (pkt.GuardDrop);
	// MSSClamp lowers TCP SYN MSS to the channel's payload.
	Guard, MSSClamp bool
	// BcastPPS and BcastRate (bytes per second) bound broadcast and
	// multicast per channel and direction; 0 or negative: unlimited.
	BcastPPS, BcastRate int64
	// Clock times aging and limits; nil: the system clock.
	Clock timeshim.Clock
	// Log receives warnings and MAC bindings; nil: discarded.
	Log *slog.Logger
}

// SendStats are a channel's send counts: packets sent and packets refused
// above the path's payload limit.
type SendStats struct{ Sent, TooBig uint64 }

// StatsSource reports a channel's send counts.
type StatsSource interface {
	SendStats() SendStats
}

// Endpoint is one owner's live channel at a Switch. Set the exported fields
// before Attach and do not change them after; attach an Endpoint once.
type Endpoint struct {
	// Owner owns the endpoint's learned MACs; positive. A newer endpoint
	// of the same owner replaces this one and takes over its MACs.
	Owner int64
	// Group and Peer: endpoints of one group that all set Peer switch
	// frames between each other.
	Group    int64
	Peer     bool
	replaced atomic.Bool // set when a newer endpoint took over

	// MaxMACs is the owner's own MAC cap; 0 or negative: none.
	MaxMACs int
	// Conn carries one frame per Read and Write. A Write refused above
	// the path's payload returns an error matching tunx.ErrTooBig.
	Conn net.Conn
	// MTU is the channel's current MTU; frames above it plus the
	// Ethernet header and tags are dropped. Nil: no bound.
	MTU func() int
	// Payload is the channel's current datagram payload for the MSS
	// clamp; nil: no clamp.
	Payload func() int
	// Stats reads the channel's send counts for Switch.Stats; nil: none.
	Stats StatsSource

	mu      sync.Mutex // the buckets
	in, out pkt.BcastLimit
	tagged  map[uint16]*[2]pkt.BcastLimit
}

func (ep *Endpoint) fits(b []byte, f pkt.Frame) bool {
	return ep.MTU == nil || len(b) <= f.MaxLen(ep.MTU())
}

func (ep *Endpoint) payload() int {
	if ep.Payload == nil {
		return 0
	}
	return ep.Payload()
}

// Stats is a Switch's state and frame counts.
type Stats struct {
	Channels   int    // live channels
	MACs       int    // learned access MACs
	LANMACs    int    // recently observed LAN sources
	Frames     uint64 // forwarded
	Guarded    uint64 // dropped by the guard or the policy
	Loop       uint64 // a MAC seen on the other side
	Conflict   uint64 // a MAC held by another owner
	MACLimit   uint64 // per-channel or total MAC cap reached
	Bcast      uint64 // over the broadcast and multicast limits
	Unknown    uint64 // unicast to no channel (never flooded)
	TooBig     uint64 // above the channel's MTU
	Filtered   uint64 // link-local groups, group sources, runts
	PathTooBig uint64 // channel writes refused with tunx.ErrTooBig
	Errors     uint64 // port or channel write errors
	Replaced   uint64 // channels taken over by a newer one
	Clamped    uint64 // TCP SYNs whose MSS was lowered
	// Sends sums the live channels' StatsSource counts.
	Sends SendStats
}

type counters struct {
	frames, guarded, loop, conflict, macLimit, bcast, unknown, tooBig, filtered, dropped, errors, replaced, clamped atomic.Uint64
}

// Only the outer tag selects a forwarding domain.
type macKey struct {
	pkt.MAC
	vlan uint16
}

// macEntry is one learned access MAC, owned by an owner (not by one
// channel) in that owner's group.
//
// Each entry is on two lists: the table's, ordered by seen (least recently
// seen first), and its owner's, ordered by since and then MAC (the owner's
// primary MAC first). Readers take their time before the lock, so an
// entry is placed by walking back from the tail: usually zero or a few
// steps.
type macEntry struct {
	mac   macKey
	owner int64
	group int64
	since time.Time
	seen  time.Time
	port  tunx.Device // per-MAC attachers: the MAC's own port

	prev, next   *macEntry // the table's list by seen
	oprev, onext *macEntry // the owner's list by since
}

// macList is a list of entries linked through prev and next (owner false)
// or oprev and onext (owner true).
type macList struct {
	head, tail *macEntry
	n          int
	owner      bool
}

func (l *macList) links(e *macEntry) (prev, next **macEntry) {
	if l.owner {
		return &e.oprev, &e.onext
	}
	return &e.prev, &e.next
}

// insertAfter links e after at; at nil: at the head.
func (l *macList) insertAfter(at, e *macEntry) {
	prev, next := l.links(e)
	*prev = at
	if at == nil {
		*next = l.head
		l.head = e
	} else {
		_, atNext := l.links(at)
		*next = *atNext
		*atNext = e
	}
	if *next == nil {
		l.tail = e
	} else {
		nextPrev, _ := l.links(*next)
		*nextPrev = e
	}
	l.n++
}

func (l *macList) remove(e *macEntry) {
	prev, next := l.links(e)
	if *prev == nil {
		l.head = *next
	} else {
		_, p := l.links(*prev)
		*p = *next
	}
	if *next == nil {
		l.tail = *prev
	} else {
		n, _ := l.links(*next)
		*n = *prev
	}
	*prev, *next = nil, nil
	l.n--
}

// before is the owner order: older since first, the lower MAC among
// equally old ones (the same answer for every port).
func before(a, b *macEntry) bool {
	return a.since.Before(b.since) || a.since.Equal(b.since) && bytes.Compare(a.mac.MAC[:], b.mac.MAC[:]) < 0
}

type hostService struct {
	mac  pkt.MAC
	dhcp bool
}

// Switch is a learning switch between one LAN attachment and the owners'
// channels. Its methods are safe for concurrent use.
type Switch struct {
	c     Config
	clock timeshim.Clock
	n     counters

	// sweepDone joins the previous cleanup without holding mu across Close.
	sweepDone chan struct{}
	mu        sync.Mutex
	sc        *lifecycle.Scope
	services  map[netip.Addr]hostService // verified host services on the host output
	host      tunx.HostOutput
	shared    tunx.Device
	eps       map[int64]*Endpoint // live channel by owner
	macs      map[macKey]*macEntry
	lru       macList            // every entry, least recently seen first
	owners    map[int64]*macList // each owner's entries, primary first
	lan       map[macKey]time.Time
	warned    time.Time
	// warnHolder, warnPending and boundPending carry log records out of
	// learnLocked; learn writes them after unlocking.
	warnHolder   int64
	warnPending  bool
	boundPending bool
	closing      bool
	trash        []tunx.Device // removed ports, closed by unlock
}

// New returns a switch over c.Attacher; Start opens its LAN side.
func New(c Config) *Switch {
	return &Switch{c: c, clock: timeshim.Or(c.Clock), eps: map[int64]*Endpoint{}, macs: map[macKey]*macEntry{}, owners: map[int64]*macList{}, lan: map[macKey]time.Time{}}
}

func (s *Switch) log() *slog.Logger {
	if s.c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.c.Log
}

// Start opens the shared LAN port and runs the readers and the aging sweep
// in sc. Everything the switch created, the attacher included, closes when
// sc ends.
func (s *Switch) Start(sc *lifecycle.Scope) error {
	s.mu.Lock()
	s.sc = sc
	s.mu.Unlock()
	if s.c.Attacher.Shared() {
		dev, err := s.c.Attacher.Open(nil)
		if err != nil {
			s.close()
			return err
		}
		s.mu.Lock()
		s.shared = dev
		s.mu.Unlock()
		if err := sc.Go("l2switch.lan", func(context.Context) error { s.readLAN(dev, nil, nil); return nil }); err != nil {
			s.close()
			return err
		}
	}
	if s.c.OpenBroadcast != nil {
		dev, err := s.c.OpenBroadcast()
		if err != nil {
			s.close()
			return err
		}
		s.mu.Lock()
		s.shared = dev
		s.mu.Unlock()
		if err = sc.Go("l2switch.broadcast", func(context.Context) error {
			readFrames(dev, func(b []byte) {
				if len(b) >= pkt.EthHeader && pkt.IsGroup(pkt.MAC(b[:6])) {
					s.fromLAN(b, nil, nil)
				}
			})
			return nil
		}); err != nil {
			s.close()
			return err
		}
	}
	if attacher, ok := s.c.Attacher.(tunx.HostOutputAttacher); ok && s.c.Policy != nil {
		if err := s.startHostOutput(sc, attacher); err != nil {
			s.log().Warn("l2switch: local LAN services unavailable", "err", err)
		}
	}
	err := sc.Go("l2switch.sweep", func(ctx context.Context) error {
		t := timeshim.NewTimer(s.clock, sweepTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				s.close()
				return nil
			case <-t.C:
				s.Sweep()
				t.Reset(sweepTick)
			}
		}
	})
	if err != nil {
		s.close()
	}
	return err
}

// Host output has its own reader. A bridge TAP sees local and external
// frames alike, and a private macvlan may never see its parent's output.
func (s *Switch) startHostOutput(sc *lifecycle.Scope, attacher tunx.HostOutputAttacher) error {
	host, err := attacher.OpenHostOutput()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.host = host
	s.services = make(map[netip.Addr]hostService)
	s.mu.Unlock()
	err = sc.Go("l2switch.host", func(ctx context.Context) error {
		closeHost := sync.OnceFunc(func() { _ = host.Close() })
		stop := context.AfterFunc(ctx, closeHost)
		defer stop()
		defer closeHost()
		s.readLAN(host, nil, host)
		return nil
	})
	if err != nil {
		_ = host.Close()
	}
	return err
}

// close releases the ports and the attachment after a running Sweep has
// closed its ports.
func (s *Switch) close() {
	s.mu.Lock()
	s.closing = true
	sweep := s.sweepDone
	s.mu.Unlock()
	if sweep != nil {
		<-sweep
	}
	s.mu.Lock()
	var devs []tunx.Device
	for _, e := range s.macs {
		if e.port != nil {
			devs = append(devs, e.port)
		}
	}
	clear(s.macs)
	clear(s.owners)
	s.lru = macList{}
	if s.shared != nil {
		devs = append(devs, s.shared)
		s.shared = nil
	}
	s.mu.Unlock()
	for _, d := range devs {
		_ = d.Close()
	}
	_ = s.c.Attacher.Close()
}

// Attach makes ep its owner's channel. A channel of the same owner is
// replaced (its Conn is closed and its Serve returns ErrReplaced) and ep
// takes over the owner's MAC entries and ports at once. release detaches
// ep; its entries stay until they age out.
func (s *Switch) Attach(ep *Endpoint) (release func(), err error) {
	if ep.Owner <= 0 || ep.Conn == nil {
		return nil, ErrInvalidEndpoint
	}
	ep.mu.Lock()
	ep.tagged = nil
	ep.in = pkt.NewBcastLimit(s.c.BcastPPS, s.c.BcastRate)
	ep.out = pkt.NewBcastLimit(s.c.BcastPPS, s.c.BcastRate)
	ep.mu.Unlock()
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	old := s.eps[ep.Owner]
	s.eps[ep.Owner] = ep
	s.mu.Unlock()
	if old != nil {
		old.replaced.Store(true)
		s.n.replaced.Add(1)
		_ = old.Conn.Close()
	}
	return sync.OnceFunc(func() {
		s.mu.Lock()
		if s.eps[ep.Owner] == ep {
			delete(s.eps, ep.Owner)
		}
		s.mu.Unlock()
	}), nil
}

// Serve carries ep's channel into the LAN until a Read of its Conn fails:
// ErrReplaced when a newer channel of the owner took over, otherwise nil
// (the channel ended; the read error is not reported). The switch closes
// ep.Conn only when replacing it; the caller closes it otherwise.
func (s *Switch) Serve(ep *Endpoint) error {
	buf := make([]byte, bufSize)
	for {
		n, err := ep.Conn.Read(buf)
		if err != nil {
			if ep.replaced.Load() {
				return ErrReplaced
			}
			return nil
		}
		s.fromChannel(ep, buf[:n])
	}
}

// Stats returns the switch's state and counts.
func (s *Switch) Stats() Stats {
	s.mu.Lock()
	st := Stats{Channels: len(s.eps), MACs: len(s.macs), LANMACs: len(s.lan)}
	sources := make([]StatsSource, 0, len(s.eps))
	for _, ep := range s.eps {
		if ep.Stats != nil {
			sources = append(sources, ep.Stats)
		}
	}
	s.mu.Unlock()
	for _, src := range sources {
		v := src.SendStats()
		st.Sends.Sent += v.Sent
		st.Sends.TooBig += v.TooBig
	}
	st.Frames, st.Guarded, st.Loop = s.n.frames.Load(), s.n.guarded.Load(), s.n.loop.Load()
	st.Conflict, st.MACLimit, st.Bcast = s.n.conflict.Load(), s.n.macLimit.Load(), s.n.bcast.Load()
	st.Unknown, st.TooBig, st.Filtered = s.n.unknown.Load(), s.n.tooBig.Load(), s.n.filtered.Load()
	st.PathTooBig, st.Errors, st.Replaced, st.Clamped = s.n.dropped.Load(), s.n.errors.Load(), s.n.replaced.Load(), s.n.clamped.Load()
	return st
}

// limit is the effective per-channel MAC cap: min(owner, local), local
// negative unlimited, local 0 → 1; 0 here: unlimited.
func (s *Switch) limit(owner int) int {
	local := s.c.MaxMACs
	switch {
	case local == 0:
		local = 1
	case local < 0:
		local = 0
	}
	if owner > 0 && (local == 0 || owner < local) {
		return owner
	}
	return local
}

// fromChannel switches one frame from ep (guard first).
func (s *Switch) fromChannel(ep *Endpoint, b []byte) {
	f, ok := pkt.ParseFrame(b)
	if !ep.fits(b, f) {
		s.n.tooBig.Add(1)
		return
	}
	if !ok || pkt.IsGroup(f.Src) || pkt.IsLinkLocalGroup(f.Dst) {
		s.n.filtered.Add(1)
		return
	}
	recipient := s.serviceRecipient(b, f)
	if s.c.Guard && pkt.GuardDrop(b, f) || !s.frameAllowed(b, f, nil, recipient) {
		s.n.guarded.Add(1)
		return
	}
	now := s.clock.Now()
	port := s.learn(ep, macKey{f.Src, f.VLAN}, now)
	if port == nil {
		return
	}
	if s.c.MSSClamp && pkt.ClampMSS(b, f, ep.payload()) {
		s.n.clamped.Add(1)
	}
	// A local service request belongs only on its explicit physical port.
	peer := ep.Peer && !recipient.IsValid()
	if pkt.IsGroup(f.Dst) {
		ctrl := pkt.IsControl(b, f)
		ok := s.broadcast(ep, now, ctrl, len(b), f.VLAN, false)
		if !ok {
			s.n.bcast.Add(1)
			return
		}
		s.toLAN(port, b)
		if peer {
			for _, o := range s.peers(ep) {
				s.sendLimited(o, now, ctrl, b, f)
			}
		}
		return
	}
	if peer {
		s.mu.Lock()
		e := s.macs[macKey{f.Dst, f.VLAN}]
		var o *Endpoint
		known := e != nil && e.group == ep.Group && e.owner != ep.Owner
		if known {
			o = s.eps[e.owner]
		}
		s.mu.Unlock()
		if known {
			if o == nil {
				s.n.unknown.Add(1)
				return
			}
			s.send(o, b, f)
			return
		}
	}
	s.toLAN(port, b)
}

// serviceRecipient identifies a request for a host service observed on the
// host output.
func (s *Switch) serviceRecipient(b []byte, f pkt.Frame) netip.Addr {
	if f.IP != 4 && f.IP != 6 {
		return netip.Addr{}
	}
	target, dhcp, ok := pkt.LANServiceRequest(b, f)
	if !ok {
		return netip.Addr{}
	}
	s.mu.Lock()
	host, service := s.host, s.services[target]
	s.mu.Unlock()
	if host != nil && service.mac != (pkt.MAC{}) && (!dhcp || service.dhcp) && (f.Dst == service.mac || pkt.IsGroup(f.Dst)) && host.Owns(service.mac, target) {
		return target
	}
	return netip.Addr{}
}

// frameAllowed checks decoded IP and neighbor addresses before learning a
// MAC or replicating a frame. host is set for frames read from the host
// output; recipient is a verified host service a channel frame addresses.
func (s *Switch) frameAllowed(b []byte, f pkt.Frame, host tunx.HostOutput, recipient netip.Addr) bool {
	if s.c.Policy == nil {
		return host == nil
	}
	view, ready := s.c.Policy.View()
	if !ready {
		return false
	}
	// Only the verified sender of a local service may use a host address.
	// Its destination and an NS for a different host address remain guarded.
	var sender netip.Addr
	if host != nil {
		ip, valid := pkt.ParseIP(b[f.L3Off:])
		if !valid || !pkt.HostLANService(b, f) || !host.Owns(f.Src, ip.Src) {
			return false
		}
		sender = ip.Src
	}
	n, neighbor := pkt.FrameNeighbor(b, f)
	if neighbor && (n.Sender != sender && view.BlocksControl(n.Sender, 0, 0) || n.Target != sender && n.Target != recipient && view.BlocksControl(n.Target, 0, 0) || n.Target == recipient && view.Denies(n.Target, 0, 0)) {
		return false
	}
	if f.EtherType == pkt.EtherARP {
		return neighbor
	}
	if f.EtherType == pkt.EtherVLAN || f.EtherType == pkt.EtherQinQ {
		return false
	}
	if f.IP == 0 {
		return true
	}
	ip, h, valid := pkt.EthernetIP(b, f)
	if !valid {
		return false
	}
	b = b[:f.L3Off+len(ip)]
	tr := pkt.Transport(b, f)
	var srcPort, dstPort uint16
	if tr.Proto == pkt.ProtoTCP || tr.Proto == pkt.ProtoUDP {
		if len(b) < tr.Off+4 {
			return false
		}
		srcPort, dstPort = binary.BigEndian.Uint16(b[tr.Off:]), binary.BigEndian.Uint16(b[tr.Off+2:])
	}
	// Reject fragments, routing extensions and AH (which can hide a transport).
	if !tr.OK || !tr.First || tr.Fragment || tr.Proto == 51 || h.Src.Is4() && (ip[0] != 0x45 || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0) ||
		h.Src.Is6() && h.Proto != tr.Proto && (h.Proto != 0 || tr.Proto != pkt.ProtoICMPv6 || ip[40] != pkt.ProtoICMPv6) {
		return false
	}
	if tr.Proto == pkt.ProtoICMPv6 && !neighbor && (len(b) <= tr.Off || b[tr.Off] == 135 || b[tr.Off] == 136) {
		return false // malformed or unverifiable neighbor announcement
	}
	control := pkt.IsControl(b, f)
	allows := func(a netip.Addr, port uint16) bool {
		if a.IsMulticast() || control && (a.IsUnspecified() || a.IsLinkLocalUnicast()) {
			return !view.BlocksControl(a, port, tr.Proto)
		}
		return view.Allows(a, port, tr.Proto)
	}
	if sender.IsValid() {
		if view.Denies(sender, srcPort, tr.Proto) || !allows(h.Dst, dstPort) {
			return false
		}
		if !neighbor {
			s.observeService(host, sender, f.Src, tr.Proto == pkt.ProtoUDP)
		}
		return true
	}
	if recipient.IsValid() && h.Dst == recipient {
		return allows(h.Src, srcPort) && !view.Denies(recipient, dstPort, tr.Proto)
	}
	return allows(h.Src, srcPort) && allows(h.Dst, dstPort)
}

func (s *Switch) observeService(host tunx.HostOutput, sender netip.Addr, mac pkt.MAC, dhcp bool) {
	s.mu.Lock()
	if prior, exists := s.services[sender]; exists || len(s.services) == 0 {
		if s.services != nil {
			s.services[sender] = hostService{mac: mac, dhcp: prior.dhcp || dhcp}
		}
		s.mu.Unlock()
		return
	}
	candidates := maps.Clone(s.services)
	s.mu.Unlock()
	maps.DeleteFunc(candidates, func(ip netip.Addr, service hostService) bool { return host.Owns(service.mac, ip) })
	s.mu.Lock()
	defer s.mu.Unlock()
	for ip, old := range candidates {
		if s.services[ip] == old {
			delete(s.services, ip)
		}
	}
	if s.services != nil {
		s.services[sender] = hostService{mac: mac, dhcp: s.services[sender].dhcp || dhcp}
	}
}

// peers are the other live peer channels of ep's group.
func (s *Switch) peers(ep *Endpoint) []*Endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Endpoint
	for _, o := range s.eps {
		if o != ep && o.Group == ep.Group && o.Peer {
			out = append(out, o)
		}
	}
	return out
}

// learn records src as ep's owner's MAC and returns the LAN port to send
// its frames on; nil when the frame is dropped (counted).
func (s *Switch) learn(ep *Endpoint, src macKey, now time.Time) tunx.Device {
	s.mu.Lock()
	port, done, need := s.learnLocked(ep, src, now)
	holder, warn, bound := s.warnHolder, s.warnPending, s.boundPending
	s.warnPending, s.boundPending = false, false
	s.unlock()
	if warn {
		s.log().Warn("l2switch: a MAC held by another owner", "mac", net.HardwareAddr(src.MAC[:]).String(), "owner", ep.Owner, "holder", holder)
	}
	if bound {
		s.logBound(ep, src)
	}
	if done || !need {
		return port
	}
	// A per-MAC attacher: the port is created outside the lock.
	dev, err := s.c.Attacher.Open(src.MAC[:])
	if err != nil {
		s.n.errors.Add(1)
		s.log().Warn("l2switch: attach port", "mac", net.HardwareAddr(src.MAC[:]).String(), "err", err)
		return nil
	}
	s.mu.Lock()
	var drop *atomic.Uint64
	switch {
	case s.closing || s.eps[ep.Owner] != ep:
		drop = new(atomic.Uint64) // ended or replaced meanwhile: not counted
	case s.macs[src] != nil:
		// Only this channel's reader learns for its owner: another owner
		// took the MAC meanwhile.
		drop = &s.n.conflict
	case s.c.MACsTotal > 0 && len(s.macs) >= s.c.MACsTotal:
		drop = &s.n.macLimit
	}
	if drop != nil {
		s.mu.Unlock()
		_ = dev.Close()
		drop.Add(1)
		return nil
	}
	s.bindMAC(ep, src, now, dev)
	sc := s.sc
	s.mu.Unlock()
	s.logBound(ep, src)
	pm := src
	if sc == nil || sc.Go("l2switch.port", func(context.Context) error { s.readLAN(dev, &pm, nil); return nil }) != nil {
		s.mu.Lock()
		s.removeLocked(src)
		s.mu.Unlock()
		_ = dev.Close()
		return nil
	}
	return dev
}

// learnLocked: port and done when decided here (port nil: dropped); need
// when a per-MAC port must be opened.
func (s *Switch) learnLocked(ep *Endpoint, src macKey, now time.Time) (port tunx.Device, done, need bool) {
	if s.closing || s.eps[ep.Owner] != ep {
		return nil, true, false
	}
	e := s.macs[src]
	if e != nil && e.owner == ep.Owner {
		e.group = ep.Group
		if now.After(e.seen) {
			e.seen = now
			s.lru.remove(e)
			s.insertSeenLocked(e)
		}
		if e.port != nil {
			return e.port, true, false
		}
		return s.shared, true, false
	}
	if e != nil && now.Sub(e.seen) < MACAge {
		s.n.conflict.Add(1)
		if now.Sub(s.warned) >= 10*time.Second {
			s.warned, s.warnPending, s.warnHolder = now, true, e.owner
		}
		return nil, true, false
	}
	if t, ok := s.lan[src]; ok && now.Sub(t) < MACAge {
		s.n.loop.Add(1)
		return nil, true, false
	}
	if e != nil {
		s.discardLocked(src)
	}
	if lim := s.limit(ep.MaxMACs); lim > 0 && s.ownedLocked(ep.Owner) >= lim {
		s.n.macLimit.Add(1)
		return nil, true, false
	}
	if s.c.MACsTotal > 0 && len(s.macs) >= s.c.MACsTotal && !s.evictLocked(now) {
		s.n.macLimit.Add(1)
		return nil, true, false
	}
	if !s.c.Attacher.Shared() {
		return nil, false, true
	}
	if s.shared == nil {
		return nil, true, false
	}
	s.bindMAC(ep, src, now, nil)
	s.boundPending = true
	return s.shared, true, false
}

// bindMAC records newly admitted ownership under the switch lock.
func (s *Switch) bindMAC(ep *Endpoint, src macKey, now time.Time, dev tunx.Device) {
	e := &macEntry{mac: src, owner: ep.Owner, group: ep.Group, since: now, seen: now, port: dev}
	s.macs[src] = e
	s.insertSeenLocked(e)
	l := s.owners[ep.Owner]
	if l == nil {
		l = &macList{owner: true}
		s.owners[ep.Owner] = l
	}
	at := l.tail
	for at != nil && before(e, at) {
		at = at.oprev
	}
	l.insertAfter(at, e)
}

// insertSeenLocked links e into the table list by seen.
func (s *Switch) insertSeenLocked(e *macEntry) {
	at := s.lru.tail
	for at != nil && e.seen.Before(at.seen) {
		at = at.prev
	}
	s.lru.insertAfter(at, e)
}

// ownedLocked is the number of owner's entries.
func (s *Switch) ownedLocked(owner int64) int {
	if l := s.owners[owner]; l != nil {
		return l.n
	}
	return 0
}

// logBound logs a new binding; called without the lock.
func (s *Switch) logBound(ep *Endpoint, src macKey) {
	if s.c.Log != nil {
		s.c.Log.Info("l2switch: MAC bound", "owner", ep.Owner, "group", ep.Group, "mac", net.HardwareAddr(src.MAC[:]).String())
	}
}

// evictLocked removes the entry idle longest if it is idle ≥ EvictIdle.
func (s *Switch) evictLocked(now time.Time) bool {
	e := s.lru.head
	if e == nil || now.Sub(e.seen) < EvictIdle {
		return false
	}
	s.discardLocked(e.mac)
	return true
}

// removeLocked deletes m's entry and returns its port to close.
func (s *Switch) removeLocked(m macKey) tunx.Device {
	e := s.macs[m]
	if e == nil {
		return nil
	}
	delete(s.macs, m)
	s.lru.remove(e)
	l := s.owners[e.owner]
	if l.remove(e); l.n == 0 {
		delete(s.owners, e.owner)
	}
	return e.port
}

// discardLocked removes m's entry; its port closes at unlock.
func (s *Switch) discardLocked(m macKey) {
	if d := s.removeLocked(m); d != nil {
		s.trash = append(s.trash, d)
	}
}

// unlock releases the lock and closes the ports removed under it.
func (s *Switch) unlock() {
	t := s.trash
	s.trash = nil
	s.mu.Unlock()
	for _, d := range t {
		_ = d.Close()
	}
}

// Sweep ages the MAC entries and the LAN-side sightings. Start runs it
// periodically. It returns only after the ports of all entries aged out so
// far, by this or a concurrent Sweep, are closed.
func (s *Switch) Sweep() {
	now := s.clock.Now()
	s.mu.Lock()
	var devs []tunx.Device
	for e := s.lru.head; e != nil && now.Sub(e.seen) >= MACAge; e = s.lru.head {
		if d := s.removeLocked(e.mac); d != nil {
			devs = append(devs, d)
		}
	}
	for m, t := range s.lan {
		if now.Sub(t) >= MACAge {
			delete(s.lan, m)
		}
	}
	previous := s.sweepDone
	var done chan struct{}
	if len(devs) != 0 {
		done = make(chan struct{})
		s.sweepDone = done
	}
	s.mu.Unlock()
	if previous != nil {
		<-previous
	}
	if done == nil {
		return
	}
	defer func() {
		close(done)
		s.mu.Lock()
		if s.sweepDone == done {
			s.sweepDone = nil
		}
		s.mu.Unlock()
	}()
	for _, d := range devs {
		_ = d.Close()
	}
}

func (s *Switch) toLAN(port tunx.Device, b []byte) {
	if _, err := port.Write(b); err != nil {
		s.n.errors.Add(1)
		return
	}
	s.n.frames.Add(1)
}

func (s *Switch) send(ep *Endpoint, b []byte, f pkt.Frame) {
	if !ep.fits(b, f) {
		s.n.tooBig.Add(1)
		return
	}
	if _, err := ep.Conn.Write(b); err != nil {
		if errors.Is(err, tunx.ErrTooBig) {
			s.n.dropped.Add(1)
		} else {
			s.n.errors.Add(1)
		}
		return
	}
	s.n.frames.Add(1)
}

func (s *Switch) broadcast(ep *Endpoint, now time.Time, ctrl bool, size int, vid uint16, out bool) bool {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if vid == 0 {
		if out {
			return ep.out.Allow(now, ctrl, size)
		}
		return ep.in.Allow(now, ctrl, size)
	}
	if ep.tagged == nil {
		ep.tagged = make(map[uint16]*[2]pkt.BcastLimit)
	}
	pair := ep.tagged[vid]
	if pair == nil {
		pair = &[2]pkt.BcastLimit{pkt.NewBcastLimit(s.c.BcastPPS, s.c.BcastRate), pkt.NewBcastLimit(s.c.BcastPPS, s.c.BcastRate)}
		ep.tagged[vid] = pair
	}
	if out {
		return pair[1].Allow(now, ctrl, size)
	}
	return pair[0].Allow(now, ctrl, size)
}

func (s *Switch) sendLimited(ep *Endpoint, now time.Time, ctrl bool, b []byte, f pkt.Frame) {
	ok := s.broadcast(ep, now, ctrl, len(b), f.VLAN, true)
	if !ok {
		s.n.bcast.Add(1)
		return
	}
	s.send(ep, b, f)
}

// readLAN reads one LAN port until it fails: the shared port (pm nil), the
// port of access MAC *pm, or the host output (host set).
func (s *Switch) readLAN(dev io.Reader, pm *macKey, host tunx.HostOutput) {
	readFrames(dev, func(b []byte) { s.fromLAN(b, pm, host) })
}

func readFrames(dev io.Reader, receive func([]byte)) {
	buf := make([]byte, bufSize)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			return
		}
		receive(buf[:n])
	}
}

// lanCap bounds the LAN-side sightings (loop protection only).
func (s *Switch) lanCap() int {
	if s.c.MACsTotal > 0 {
		return s.c.MACsTotal
	}
	return 65536
}

// fromLAN delivers one frame from the LAN.
func (s *Switch) fromLAN(b []byte, pm *macKey, host tunx.HostOutput) {
	f, ok := pkt.ParseFrame(b)
	if !ok || pkt.IsLinkLocalGroup(f.Dst) {
		s.n.filtered.Add(1)
		return
	}
	if !s.frameAllowed(b, f, host, netip.Addr{}) {
		s.n.guarded.Add(1)
		return
	}
	now := s.clock.Now()
	var targets []*Endpoint
	s.mu.Lock()
	if e := s.macs[macKey{f.Src, f.VLAN}]; e != nil && now.Sub(e.seen) < MACAge {
		s.mu.Unlock()
		s.n.loop.Add(1) // a channel's MAC from the LAN
		return
	}
	if _, ok := s.lan[macKey{f.Src, f.VLAN}]; ok || len(s.lan) < s.lanCap() {
		s.lan[macKey{f.Src, f.VLAN}] = now
	}
	switch {
	case pkt.IsGroup(f.Dst):
		if pm == nil {
			for _, ep := range s.eps {
				targets = append(targets, ep)
			}
			break
		}
		if s.c.OpenBroadcast != nil {
			s.mu.Unlock()
			return
		}
		// Every MAC port gets its copy: deliver it once per channel, on
		// the owner's oldest port.
		if e := s.macs[*pm]; e != nil && s.owners[e.owner].head == e {
			if ep := s.eps[e.owner]; ep != nil {
				targets = append(targets, ep)
			}
		}
	default:
		if e := s.macs[macKey{f.Dst, f.VLAN}]; e != nil {
			if ep := s.eps[e.owner]; ep != nil {
				targets = append(targets, ep)
			}
		}
	}
	s.mu.Unlock()
	if len(targets) == 0 {
		if !pkt.IsGroup(f.Dst) {
			s.n.unknown.Add(1)
		}
		return
	}
	if !pkt.IsGroup(f.Dst) {
		if s.c.MSSClamp && pkt.ClampMSS(b, f, targets[0].payload()) {
			s.n.clamped.Add(1)
		}
		s.send(targets[0], b, f)
		return
	}
	ctrl := pkt.IsControl(b, f)
	for _, ep := range targets {
		s.sendLimited(ep, now, ctrl, b, f)
	}
}
