package pkt

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"time"
)

// DHCP message types (option 53).
const (
	DHCPDiscover = 1
	DHCPOffer    = 2
	DHCPRequest  = 3
	DHCPAck      = 5
	DHCPNak      = 6
	DHCPDecline  = 4
	DHCPRelease  = 7
)

// DHCP timing: retransmission from 4 s doubling to 64 s (RFC 2131
// §4.1), renewal retries at least every 60 s.
const (
	dhcpRetryInitial = 4 * time.Second
	dhcpRetryMax     = 64 * time.Second
	dhcpRenewFloor   = 60 * time.Second
)

var dhcpMagic = [4]byte{99, 130, 83, 99}

// Lease holds an acquired DHCPv4 binding and its advertised settings.
type Lease struct {
	Addr   netip.Prefix
	Router netip.Addr
	DNS    []netip.Addr
	Server netip.Addr
	// Acquired is when the ACK arrived; T1, T2, Time the renewal,
	// rebinding and lease times (Time 0: infinite).
	Acquired     time.Time
	T1, T2, Time time.Duration

	serverMAC MAC
}

// Expiry returns when the lease ends, or the zero time for an infinite
// lease. It is safe on a nil lease.
func (l *Lease) Expiry() time.Time {
	if l == nil || l.Time == 0 {
		return time.Time{}
	}
	return l.Acquired.Add(l.Time)
}

// dhcpMsg is a parsed DHCP reply.
type dhcpMsg struct {
	complete bool
	typ      byte
	xid      uint32
	yiaddr   netip.Addr
	lease    Lease
}

// Clock supplies the lease timestamps and cancellable deadlines used by DHCP.
type Clock interface {
	Now() time.Time
	NewTimer(delay time.Duration) (deadline <-chan time.Time, stop func() bool)
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }
func (systemClock) NewTimer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// DHCPClient is the client state.
type DHCPClient struct {
	trustedIP  netip.Addr
	trustedMAC MAC
	mac        MAC
	send       func([]byte) bool
	apply      func(*Lease) // the new lease, or nil when it ended
	log        *slog.Logger
	clock      Clock
	in         chan dhcpReply
	kick       chan struct{}
	last       netip.Addr // the last leased address, asked for again
}

type dhcpReply struct {
	b   []byte
	src MAC
}

// NewDHCP returns the DHCPv4 client of the access MAC m: send writes a
// frame to the link (false when the link is down), apply gets each new lease
// (nil when it ended). A nil clock uses system time and a nil logger uses slog.Default().
func NewDHCP(m MAC, send func([]byte) bool, apply func(*Lease), clock Clock, log *slog.Logger) *DHCPClient {
	if clock == nil {
		clock = systemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &DHCPClient{mac: m, send: send, apply: apply, clock: clock, log: log, in: make(chan dhcpReply, 8), kick: make(chan struct{}, 1)}
}

// TrustServer pins replies to this server on a directly attached LAN.
func (d *DHCPClient) TrustServer(ip netip.Addr, mac MAC) { d.trustedIP, d.trustedMAC = ip, mac }

// Deliver takes an incoming frame; true when it was a DHCP reply
// for this client (consumed).
func (d *DHCPClient) Deliver(b []byte, f Frame) bool {
	if f.IP != 4 || f.PPPoE || f.VLANs != 0 || f.Dst != d.mac && f.Dst != BroadcastMAC {
		return false
	}
	t := Transport(b, f)
	if !t.OK || !t.First || t.Proto != ProtoUDP || len(b) < t.Off+8 || binary.BigEndian.Uint16(b[t.Off+2:]) != 68 {
		return false
	}
	if d.trustedIP.IsValid() {
		ip := b[f.L3Off:]
		if f.Src != d.trustedMAC || len(ip) < 20 {
			return false
		}
		size := int(binary.BigEndian.Uint16(ip[2:]))
		if size > len(ip) {
			return false
		}
		r, ok := ParseRouted(ip[:size])
		if !ok || r.Flow.Proto != ProtoUDP || r.Flow.Src != netip.AddrPortFrom(d.trustedIP, 67) {
			return false
		}
		b = b[:f.L3Off+size]
	}
	select {
	case d.in <- dhcpReply{append([]byte(nil), b[t.Off+8:]...), f.Src}:
	default:
	}
	return true
}

// LeaseEnd says how a client gives up a DHCPv4 lease.
type LeaseEnd uint8

// Ways to end a lease.
const (
	// LeaseRelease returns an address the client no longer uses.
	LeaseRelease LeaseEnd = iota + 1
	// LeaseDecline reports an address that conflicted on the server's LAN.
	LeaseDecline
)

// String returns "release", "decline" or "invalid".
func (e LeaseEnd) String() string {
	switch e {
	case LeaseRelease:
		return "release"
	case LeaseDecline:
		return "decline"
	}
	return "invalid"
}

// FinishLease sends a DHCPRELEASE or DHCPDECLINE for l. It is best effort
// during link teardown and ignores an invalid end.
func (d *DHCPClient) FinishLease(l *Lease, end LeaseEnd) {
	switch end {
	case LeaseDecline:
		d.send(d.frame(DHCPDecline, newXID(), netip.Addr{}, l.Addr.Addr(), l.Server, nil))
	case LeaseRelease:
		d.send(d.frame(DHCPRelease, newXID(), l.Addr.Addr(), netip.Addr{}, l.Server, l))
	}
}

// LinkUp tells the client its frame link is available: an unbound client
// retries now.
func (d *DHCPClient) LinkUp() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// Run holds a lease until ctx ends; the lease is removed at the end.
func (d *DHCPClient) Run(ctx context.Context) {
	defer d.apply(nil)
	for ctx.Err() == nil {
		l := d.acquire(ctx)
		if l == nil {
			return
		}
		d.last = l.Addr.Addr()
		d.apply(l)
		d.log.Info("packet: DHCP lease", "addr", l.Addr.String(), "router", l.Router.String(), "lease", l.Time)
		d.maintain(ctx, l)
		d.apply(nil)
	}
}

func newXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// acquire runs DISCOVER/OFFER/REQUEST/ACK until a lease; nil when ctx
// ended.
func (d *DHCPClient) acquire(ctx context.Context) *Lease {
	wait := dhcpRetryInitial
	for ctx.Err() == nil {
		xid := newXID()
		// A link-up notification retries an unsent frame immediately.
		sent := d.send(d.frame(DHCPDiscover, xid, netip.Addr{}, d.last, netip.Addr{}, nil))
		m, ok := d.wait(ctx, xid, wait, !sent)
		if ok && m.typ == DHCPOffer {
			d.send(d.frame(DHCPRequest, xid, netip.Addr{}, m.yiaddr, m.lease.Server, nil))
			r, got := d.wait(ctx, xid, dhcpRetryInitial, false)
			if got && r.typ == DHCPAck && (!d.trustedIP.IsValid() || r.yiaddr == m.yiaddr) {
				return &r.lease
			}
			continue // NAK or no answer: start over
		}
		if !ok && ctx.Err() == nil && wait < dhcpRetryMax {
			wait *= 2
		}
	}
	return nil
}

// maintain renews (unicast to the server) from T1 and rebinds
// (broadcast) from T2 until the lease ends; it returns when the lease is
// gone (expired, NAK) or ctx ended.
func (d *DHCPClient) maintain(ctx context.Context, l *Lease) {
	if l.Time == 0 {
		<-ctx.Done()
		return
	}
	for {
		at := l.Acquired
		now := d.clock.Now()
		var step time.Duration
		rebind := false
		switch {
		case now.Before(at.Add(l.T1)):
			if !d.sleep(ctx, at.Add(l.T1).Sub(now)) {
				return
			}
			continue
		case now.Before(at.Add(l.T2)):
			step = max(at.Add(l.T2).Sub(now)/2, dhcpRenewFloor)
		case now.Before(at.Add(l.Time)):
			rebind = true
			step = max(at.Add(l.Time).Sub(now)/2, dhcpRenewFloor)
		default:
			d.log.Info("packet: DHCP lease expired", "addr", l.Addr.String())
			return
		}
		step = min(step, at.Add(l.Time).Sub(now))
		xid := newXID()
		if rebind {
			d.send(d.frame(DHCPRequest, xid, l.Addr.Addr(), netip.Addr{}, netip.Addr{}, nil))
		} else {
			d.send(d.frame(DHCPRequest, xid, l.Addr.Addr(), netip.Addr{}, netip.Addr{}, l))
		}
		r, ok := d.wait(ctx, xid, step, false)
		switch {
		case ctx.Err() != nil:
			return
		case ok && r.typ == DHCPAck && r.yiaddr == l.Addr.Addr():
			l = &r.lease
			d.apply(l)
		case ok && r.typ == DHCPAck && d.trustedIP.IsValid():
			return // caller withdraws and probes a changed binding
		case ok && r.typ == DHCPNak:
			d.log.Info("packet: DHCP lease refused", "addr", l.Addr.String())
			return
		}
	}
}

func (d *DHCPClient) sleep(ctx context.Context, dur time.Duration) bool {
	deadline, stop := d.clock.NewTimer(dur)
	defer stop()
	select {
	case <-ctx.Done():
		return false
	case <-deadline:
		return true
	}
}

// wait waits up to d for the reply to xid; a link-up notification ends the
// wait early when kickable.
func (d *DHCPClient) wait(ctx context.Context, xid uint32, dur time.Duration, kickable bool) (dhcpMsg, bool) {
	deadline, stop := d.clock.NewTimer(dur)
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return dhcpMsg{}, false
		case <-deadline:
			return dhcpMsg{}, false
		case <-d.kick:
			if kickable {
				return dhcpMsg{}, false
			}
		case r := <-d.in:
			m, ok := parseDHCP(r.b, d.mac, d.clock.Now())
			if ok && (m.typ != DHCPAck || !m.yiaddr.IsUnspecified()) && m.xid == xid && (!d.trustedIP.IsValid() || m.lease.Server == d.trustedIP && (m.typ == DHCPNak || m.complete)) {
				m.lease.serverMAC = r.src
				return m, true
			}
		}
	}
}

// frame builds a client message: DISCOVER (want: the address asked for),
// REQUEST selecting (want, server), REQUEST renewing/rebinding (ciaddr;
// unicast to l's server when l is set).
func (d *DHCPClient) frame(typ byte, xid uint32, ciaddr, want, server netip.Addr, l *Lease) []byte {
	m := make([]byte, 240, 300)
	m[0], m[1], m[2] = 1, 1, 6 // BOOTREQUEST, Ethernet
	binary.BigEndian.PutUint32(m[4:8], xid)
	if ciaddr.IsValid() {
		a := ciaddr.As4()
		copy(m[12:16], a[:])
	}
	copy(m[28:34], d.mac[:])
	copy(m[236:240], dhcpMagic[:])
	m = append(m, 53, 1, typ)
	m = append(m, 61, 7, 1)
	m = append(m, d.mac[:]...)
	m = append(m, 55, 6, 1, 3, 6, 51, 58, 59)
	if want.IsValid() {
		a := want.As4()
		m = append(m, 50, 4, a[0], a[1], a[2], a[3])
	}
	if server.IsValid() {
		a := server.As4()
		m = append(m, 54, 4, a[0], a[1], a[2], a[3])
	}
	m = append(m, 255)
	for len(m) < 300 {
		m = append(m, 0)
	}
	if l != nil {
		return UDP4Frame(l.serverMAC, d.mac, ciaddr, l.Server, 68, 67, m)
	}
	src := netip.IPv4Unspecified()
	if ciaddr.IsValid() {
		src = ciaddr
	}
	return UDP4Frame(BroadcastMAC, d.mac, src, netip.AddrFrom4([4]byte{255, 255, 255, 255}), 68, 67, m)
}

// parseDHCP reads a BOOTREPLY for chaddr m.
func parseDHCP(b []byte, m MAC, now time.Time) (dhcpMsg, bool) {
	var r dhcpMsg
	if len(b) < 240 || b[0] != 2 || b[1] != 1 || b[2] != 6 || [6]byte(b[28:34]) != m || [4]byte(b[236:240]) != dhcpMagic {
		return r, false
	}
	r.xid = binary.BigEndian.Uint32(b[4:8])
	r.yiaddr = netip.AddrFrom4([4]byte(b[16:20]))
	bits := -1
	var lease, t1, t2 uint32
	o := b[240:]
	for len(o) > 0 {
		code := o[0]
		if code == 255 {
			break
		}
		if code == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return r, false
		}
		v := o[2 : 2+int(o[1])]
		switch {
		case code == 53 && len(v) == 1:
			r.typ = v[0]
		case code == 54 && len(v) == 4:
			r.lease.Server = netip.AddrFrom4([4]byte(v))
		case code == 1 && len(v) == 4:
			bits = maskBits(v)
		case code == 3 && len(v) >= 4:
			r.lease.Router = netip.AddrFrom4([4]byte(v[:4]))
		case code == 6:
			for i := 0; i+4 <= len(v); i += 4 {
				r.lease.DNS = append(r.lease.DNS, netip.AddrFrom4([4]byte(v[i:i+4])))
			}
		case code == 51 && len(v) == 4:
			lease = binary.BigEndian.Uint32(v)
		case code == 58 && len(v) == 4:
			t1 = binary.BigEndian.Uint32(v)
		case code == 59 && len(v) == 4:
			t2 = binary.BigEndian.Uint32(v)
		}
		o = o[2+len(v):]
	}
	if r.typ == 0 {
		return r, false
	}
	if r.typ == DHCPAck || r.typ == DHCPOffer {
		if r.yiaddr.IsUnspecified() {
			return r, r.typ == DHCPAck // DHCPINFORM ACK carries parameters without a lease
		}
		r.complete = bits >= 0 && bits <= 30 && lease != 0
		if bits < 0 || bits > 30 {
			bits = 24
		}
		r.lease.Addr = netip.PrefixFrom(r.yiaddr, bits)
		r.lease.Acquired = now
		if lease == 0 {
			lease = 3600 // RFC 2131 requires it in an ACK; a missing one is an hour
		}
		if lease != 0xffffffff {
			r.lease.Time = time.Duration(lease) * time.Second
			r.lease.T1, r.lease.T2 = r.lease.Time/2, r.lease.Time*7/8
			if t1 != 0 && t1 < lease {
				r.lease.T1 = time.Duration(t1) * time.Second
			}
			if t2 != 0 && t2 < lease {
				r.lease.T2 = time.Duration(t2) * time.Second
			}
		}
	}
	return r, true
}

// maskBits is the prefix length of a contiguous IPv4 mask; -1 otherwise.
func maskBits(v []byte) int {
	x := binary.BigEndian.Uint32(v)
	n := 0
	for x&0x80000000 != 0 {
		n++
		x <<= 1
	}
	if x != 0 {
		return -1
	}
	return n
}
