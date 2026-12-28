package lanlease

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/djylb/tunx/pkt"
)

// DHCP timing follows RFC 2131 §4.1 and §4.4.5.
const (
	dhcpRetryInitial = 4 * time.Second
	dhcpRetryMax     = 64 * time.Second
	dhcpRenewFloor   = 60 * time.Second
)

var dhcpBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// DHCPConfig injects DHCPv4's frame and lease callbacks. OnSend and OnLease
// are required. NewDHCP also requires NextXID. NewDHCPRunner supplies a
// default. If TrustedIP is set, replies must come from that server and
// TrustedMAC.
type DHCPConfig struct {
	TrustedIP  netip.Addr
	NextXID    func() uint32
	OnSend     func([]byte) bool // false if the frame link is down
	OnLease    func(*Lease)      // a read-only lease, or nil when withdrawn
	MAC        pkt.MAC
	TrustedMAC pkt.MAC
	ClientID   pkt.MAC // Stable option 61 identity on a shared Ethernet port. Zero uses MAC.
}

type dhcpPhase uint8

const (
	dhcpInit dhcpPhase = iota
	dhcpSelecting
	dhcpRequesting
	dhcpBound
	dhcpRenewing
	dhcpClosed
)

// DHCPClient acquires and renews an IPv4 lease. Call Advance to start it,
// then deliver replies through Receive, notify it of an available link
// through LinkUp, and call Advance at Deadline. Recheck Deadline after
// every event. Drive these methods and Close from a single event loop.
// Callbacks run synchronously and must not reenter the state machine.
type DHCPClient struct {
	cfg      DHCPConfig
	deadline time.Time
	selected netip.Addr
	last     netip.Addr
	lease    *Lease
	retry    time.Duration
	xid      uint32
	phase    dhcpPhase
	linkDown bool
}

// NewDHCP returns a DHCPv4 client for the configured link.
func NewDHCP(cfg DHCPConfig) *DHCPClient {
	return &DHCPClient{cfg: cfg, retry: dhcpRetryInitial}
}

// DHCPInput is a parsed reply ready to pass to Receive. It owns its data
// and can be queued without retaining the Ethernet frame.
type DHCPInput struct {
	reply pkt.DHCPReply
	src   pkt.MAC
}

// ParseReply reports whether a frame is inbound DHCP traffic for the
// client. Such frames are consumed even when their payload fails to decode.
// ParseReply can run concurrently with the event loop.
func (d *DHCPClient) ParseReply(b []byte, f pkt.Frame) (DHCPInput, bool) {
	if f.IP != 4 || f.PPPoE || f.VLANs != 0 || f.Dst != d.cfg.MAC && f.Dst != pkt.BroadcastMAC {
		return DHCPInput{}, false
	}
	t := pkt.Transport(b, f)
	if !t.OK || !t.First || t.Proto != pkt.ProtoUDP || len(b) < t.Off+8 || binary.BigEndian.Uint16(b[t.Off+2:]) != 68 {
		return DHCPInput{}, false
	}
	if d.cfg.TrustedIP.IsValid() {
		ip := b[f.L3Off:]
		if f.Src != d.cfg.TrustedMAC || len(ip) < 20 {
			return DHCPInput{}, false
		}
		size := int(binary.BigEndian.Uint16(ip[2:]))
		if size > len(ip) {
			return DHCPInput{}, false
		}
		r, ok := pkt.ParseRouted(ip[:size])
		if !ok || r.Flow.Proto != pkt.ProtoUDP || r.Flow.Src != netip.AddrPortFrom(d.cfg.TrustedIP, 67) {
			return DHCPInput{}, false
		}
		b = b[:f.L3Off+size]
	}
	reply, ok := pkt.ParseDHCPReply(b[t.Off+8:], d.cfg.MAC)
	if !ok {
		return DHCPInput{}, true
	}
	return DHCPInput{reply: reply, src: f.Src}, true
}

// Deadline is the next retransmission or lease transition. A zero time
// means no wakeup is scheduled.
func (d *DHCPClient) Deadline() time.Time { return d.deadline }

// Advance starts the exchange or acts on an elapsed deadline.
func (d *DHCPClient) Advance(now time.Time) {
	if d.phase != dhcpInit && (d.deadline.IsZero() || now.Before(d.deadline)) {
		return
	}
	switch d.phase {
	case dhcpSelecting:
		d.retry = min(d.retry*2, dhcpRetryMax)
		d.discover(now)
	case dhcpInit, dhcpRequesting:
		d.discover(now)
	case dhcpBound, dhcpRenewing:
		d.renew(now)
	case dhcpClosed:
	}
}

// LinkUp retries a discovery that could not be sent while the link was down.
func (d *DHCPClient) LinkUp(now time.Time) {
	if d.phase == dhcpSelecting && d.linkDown {
		d.retry = min(d.retry*2, dhcpRetryMax)
		d.discover(now)
	}
}

func (d *DHCPClient) discover(now time.Time) {
	d.xid = d.cfg.NextXID()
	d.phase = dhcpSelecting
	d.deadline = now.Add(d.retry)
	d.linkDown = !d.send(pkt.DHCPRequestFields{Type: pkt.DHCPDiscover, XID: d.xid, Requested: d.last}, nil)
}

func (d *DHCPClient) renew(now time.Time) {
	l := d.lease
	end := l.Expiry()
	if !now.Before(end) {
		d.withdraw()
		d.discover(now)
		return
	}
	limit := l.Acquired.Add(l.T2)
	target := l
	if !now.Before(limit) {
		limit, target = end, nil // rebind by broadcast
	}
	d.xid = d.cfg.NextXID()
	d.phase = dhcpRenewing
	d.deadline = earlier(now.Add(max(limit.Sub(now)/2, dhcpRenewFloor)), limit)
	d.send(pkt.DHCPRequestFields{Type: pkt.DHCPRequest, XID: d.xid, ClientIP: l.Addr.Addr()}, target)
}

// Receive handles a reply previously accepted by ParseReply.
func (d *DHCPClient) Receive(now time.Time, in DHCPInput) {
	r := in.reply
	if r.XID != d.xid || r.Type == 0 || r.Type == pkt.DHCPAck && r.Address.IsUnspecified() {
		return
	}
	boundOptions := r.PrefixBits >= 0 && r.PrefixBits <= 30 && r.Lifetime != 0
	trusted := d.cfg.TrustedIP.IsValid()
	if trusted && (r.Server != d.cfg.TrustedIP || r.Type != pkt.DHCPNak && !boundOptions) {
		return
	}
	switch d.phase {
	case dhcpSelecting:
		if r.Type == pkt.DHCPOffer {
			d.selected = r.Address
			d.phase = dhcpRequesting
			d.deadline = now.Add(dhcpRetryInitial)
			d.send(pkt.DHCPRequestFields{Type: pkt.DHCPRequest, XID: d.xid, Requested: r.Address, Server: r.Server}, nil)
		}
	case dhcpRequesting:
		switch r.Type {
		case pkt.DHCPAck:
			if !trusted || r.Address == d.selected {
				d.bind(now, in)
				return
			}
			d.discover(now)
		case pkt.DHCPNak:
			d.discover(now)
		}
	case dhcpRenewing:
		if !now.Before(d.lease.Expiry()) || r.Type == pkt.DHCPNak || r.Type == pkt.DHCPAck && trusted && r.Address != d.last {
			d.withdraw()
			d.discover(now)
		} else if r.Type == pkt.DHCPAck && r.Address == d.last {
			d.bind(now, in)
		}
	case dhcpInit, dhcpBound, dhcpClosed:
	}
}

func (d *DHCPClient) bind(now time.Time, in DHCPInput) {
	r := in.reply
	bits := r.PrefixBits
	if bits < 0 || bits > 30 {
		bits = 24
	}
	l := &Lease{
		Addr: netip.PrefixFrom(r.Address, bits), Router: r.Router, DNS: r.DNS,
		Server: r.Server, Acquired: now, serverMAC: in.src,
	}
	switch r.Lifetime {
	case 0:
		l.Time = time.Hour // RFC 2131 requires a lease time in an ACK
	case infinite:
	default:
		l.Time = r.Lifetime
	}
	d.phase, d.deadline = dhcpBound, time.Time{}
	if l.Time != 0 {
		l.T1, l.T2 = l.Time/2, l.Time-l.Time/8
		if r.T2 != 0 && r.T2 < l.Time {
			l.T2 = r.T2
		}
		if r.T1 != 0 && r.T1 < l.Time {
			l.T1 = r.T1
		}
		d.deadline = now.Add(min(l.T1, l.T2))
	}
	d.lease, d.last, d.retry = l, r.Address, dhcpRetryInitial
	d.cfg.OnLease(l)
}

func (d *DHCPClient) withdraw() {
	if d.lease != nil {
		d.lease = nil
		d.cfg.OnLease(nil)
	}
}

// Close stops the client and withdraws its lease. Use FinishLease separately
// if the link is still available and the address is being returned.
func (d *DHCPClient) Close() {
	d.phase, d.deadline = dhcpClosed, time.Time{}
	d.withdraw()
}

// FinishLease sends a DHCPRELEASE or DHCPDECLINE for l. It can run
// concurrently with the event loop if NextXID and OnSend are safe to call
// concurrently.
func (d *DHCPClient) FinishLease(l *Lease, end LeaseEnd) {
	if l == nil {
		return
	}
	switch end {
	case LeaseDecline:
		d.send(pkt.DHCPRequestFields{Type: pkt.DHCPDecline, XID: d.cfg.NextXID(), Requested: l.Addr.Addr(), Server: l.Server}, nil)
	case LeaseRelease:
		if l.Server.Is4() {
			d.send(pkt.DHCPRequestFields{Type: pkt.DHCPRelease, XID: d.cfg.NextXID(), ClientIP: l.Addr.Addr(), Server: l.Server}, l)
		}
	}
}

func (d *DHCPClient) send(r pkt.DHCPRequestFields, target *Lease) bool {
	r.MAC, r.ClientID = d.cfg.MAC, d.cfg.ClientID
	src := r.ClientIP
	if !src.IsValid() {
		src = netip.IPv4Unspecified()
	}
	dstMAC, dst := pkt.BroadcastMAC, dhcpBroadcast
	if target != nil && target.Server.Is4() {
		dstMAC, dst = target.serverMAC, target.Server
	}
	return d.cfg.OnSend(pkt.UDP4Frame(dstMAC, r.MAC, src, dst, 68, 67, pkt.EncodeDHCPRequest(r)))
}
