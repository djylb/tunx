// Package tunx defines interfaces for packet and frame devices, LAN ports,
// versioned address and route plans, and routing policy.
//
// A program holds a [Device], obtained from a driver, and asserts the
// optional interfaces it needs: [Configurable] or [Switcher] for addresses
// and routes, [BatchDevice] for several packets per call. Package tundrv
// opens layer 3 devices, l2drv layer 2 devices on Linux, and routedrv the
// [Router] and [Guard] of a routing policy.
//
// Plans carry a version that starts at 1 and grows with each new plan.
// Repeat a failed plan with the same version.
package tunx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
)

// Layer is what a Device carries.
type Layer uint8

// Device layers: IP packets and Ethernet frames.
const (
	L3 Layer = 3
	L2 Layer = 2
)

// Device provides packet I/O on a virtual network interface. Read and Write move one
// packet (L3) or frame (L2); Read may be called by one goroutine and
// Write by another at once; Close ends a blocked Read.
//
// Give Read a buffer for the MTU and the link header. A packet that does not
// fit is dropped and reported as io.ErrShortBuffer.
type Device interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	// MTU reports the current interface MTU, or 0 if it cannot be read.
	// A platform-supplied packet device may report its provider's declared MTU.
	MTU() int
	Close() error
	Layer() Layer
	// MAC is the hardware address of an L2 device; nil for L3.
	MAC() net.HardwareAddr
}

// Headroom is the number of bytes to reserve before a packet for native
// headers. It is sufficient on every supported platform.
const Headroom = 16

// Offload describes the offloads enabled when a device was opened. TSO and
// USO indicate TCP and UDP segmentation, and GRO indicates write coalescing.
type Offload struct{ TSO, USO, GRO bool }

// BatchDevice moves packets between a device and reusable caller-owned
// buffers. Implementations may use bytes before offset for native headers.
// Use offset >= Headroom. A reader and writer may operate concurrently.
//
// Reuse the buffers between calls. Buffers with at least max(MTU, 1500) + 64
// bytes after the headroom are filled directly. For writing, use slice
// headers of their own, restore them after each call, and leave spare
// capacity behind each packet so that Linux can join segments. Handle the n
// packets of a read before its error. A device from an inherited descriptor
// has a BatchSize of 1 and no offloads.
type BatchDevice interface {
	Device
	// BatchSize is the preferred number of buffers for one operation.
	BatchSize() int
	// ReadBatch blocks for at least one packet and fills up to len(bufs)
	// entries. Each buffer must be sized for a complete packet after offset.
	// sizes must have at least len(bufs) entries. Only sizes[:n] is defined
	// on return. A packet that does not fit is discarded.
	ReadBatch(bufs [][]byte, sizes []int, offset int) (n int, err error)
	// WriteBatch sends bufs[i][offset:] and returns a count of packets.
	// Regions from offset through capacity must not overlap. The driver
	// may modify these regions and reorder or extend entries in bufs while
	// coalescing packets. On error, packets beyond the reported count
	// may have been sent.
	WriteBatch(bufs [][]byte, offset int) (n int, err error)
	Offload() Offload
}

// Configurable is a device whose addresses and routes the program owns
// (an interface its driver created): Configure sets exactly addrs and
// routes on that interface and nothing else. A device handed in by a
// platform is not Configurable: the platform applies them.
//
// Routes have masked destinations, addresses keep their host bits. Routes
// are exclusive: one that exists already on the host is an error, not a
// replacement. An empty plan removes what earlier plans installed.
type Configurable interface {
	Configure(version uint64, addrs []netip.Prefix, routes []Route) (Applied, error)
}

// Route is a direct route through the device. A valid Src requests the
// preferred source address of locally originated packets matching Dst.
//
// On Linux Src must be a local address of the same family; include it in the
// plan if the device is to own it. Drivers that cannot set it return an
// error matching errors.ErrUnsupported.
type Route struct {
	Dst netip.Prefix
	Src netip.Addr
}

// DirectRoutes makes routes without a preferred source.
func DirectRoutes(prefixes []netip.Prefix) []Route {
	if len(prefixes) == 0 {
		return nil
	}
	routes := make([]Route, len(prefixes))
	for i, p := range prefixes {
		routes[i].Dst = p
	}
	return routes
}

// SourceDevice supports per-route preferred sources and detailed readback.
// ReadConfig reports preferred addresses and exact owned routes currently
// present on this device, including their observed preferred sources.
type SourceDevice interface {
	Device
	Configurable
	ReadConfig() (addrs []netip.Prefix, routes []Route, err error)
}

// RouteOwner identifies a particular live host interface and the address
// and main-table route entries it owns. A platform-supplied device can
// implement the same contract as the built-in drivers.
type RouteOwner interface {
	Index() int
	OwnedRoutes() (addrs, routes []netip.Prefix)
}

// ForwardingProbe reads the effective forwarding switch of one family.
// A forwarding device includes its own adapter's setting when it is independent
// of the host switch.
type ForwardingProbe interface {
	Forwarding(ipv6 bool) (bool, error)
}

// Applied is the version read back for each family. A zero means that
// some requested change of that family could not be verified. Even an
// empty plan must verify deletion of previously owned items.
type Applied struct{ V4, V6 uint64 }

// ErrStaleVersion reports an application older than the latest request.
// Nonzero versions increase per device or router; a retry uses its original version.
var ErrStaleVersion = errors.New("tunx: stale configuration version")

// TunConfig asks a driver for an L3 device.
type TunConfig struct {
	// Name is the interface name; a %d in it is numbered by the driver
	// (darwin names every utun itself).
	Name string
	// MTU is between 576 and 65535.
	MTU int
	// Forward marks a device the host forwards between it and its other
	// interfaces. A driver whose system switches forwarding per
	// interface (Windows) turns it on for this interface only, and only
	// for the address families the host already forwards; it never
	// changes another interface.
	Forward bool
}

// TapConfig asks a driver for an L2 device of its own (a TAP).
type TapConfig struct {
	// Static disables kernel address and router autoconfiguration on this TAP.
	Static bool
	// Name is the interface name, like TunConfig.Name.
	Name string
	MTU  int
	MAC  net.HardwareAddr
}

// Attach is the kind of an Attacher.
type Attach string

// Attachment kinds.
const (
	// AttachBridge joins one shared TAP to an existing bridge.
	AttachBridge Attach = "bridge"
	// AttachMACVLAN creates a sub-interface per MAC on a parent.
	AttachMACVLAN Attach = "macvlan"
)

// Attacher connects L2 ports to the local network. Detect reports
// whether it works here. MTU is the LAN end's MTU (the bridge's or the
// parent's current value). Open opens the port of one MAC: a Shared
// attacher (bridge) returns its one TAP for every MAC, which stays open
// until Close; a per-MAC attacher (macvlan) creates a sub-interface whose
// MAC is mac, removed when that device is closed. Close releases
// everything it created.
type Attacher interface {
	Kind() Attach
	Detect() error
	MTU() (int, error)
	Shared() bool
	Open(mac net.HardwareAddr) (Device, error)
	Close() error
}

// Lack classifies why a host facility is unavailable, so a program can
// tell what the user can do about it without parsing the reason text.
type Lack uint8

// Kinds of Lack.
const (
	// LackNone means the facility is available.
	LackNone Lack = iota
	// LackDenied means the process lacks the privilege (root, CAP_NET_ADMIN,
	// an elevated token); running with it fixes it.
	LackDenied
	// LackNoDevice means the kernel module, device node or driver is missing.
	LackNoDevice
	// LackDisabled means a host setting turns it off (forwarding sysctl).
	LackDisabled
	// LackUnsupported means this platform or build does not have it.
	LackUnsupported
)

// Caps is what a driver can do on this host, each with the reasons it
// cannot (what the user can do about it) when it cannot.
type Caps struct {
	// NoFwd4 and NoFwd6 say why the host does not forward that address
	// family ("": it does); set by a driver with TUN.
	NoFwd4, NoFwd6 string
	// WhyTUN and WhyTAP say why TUN or TAP is false.
	WhyTUN, WhyTAP []string
	// Attach are the attachments that work here; WhyAttach why the
	// others do not, AttachWarn caveats of working ones (a wireless
	// macvlan parent).
	Attach     []Attach
	WhyAttach  []string
	AttachWarn []string
	// TUNLack classifies WhyTUN (LackNone when TUN); Fwd4Lack and
	// Fwd6Lack classify NoFwd4 and NoFwd6.
	TUNLack, Fwd4Lack, Fwd6Lack Lack
	// TUN: L3 devices can be opened; TAP: L2 devices of the driver's
	// own can be opened.
	TUN, TAP bool
	// SingleTUN: opening an L3 device ends all others of this kind on the
	// host, also those of other programs. Share one with a [Switcher].
	SingleTUN bool
}

// Uplink is a raw neighbor proxy port bound to a named Ethernet LAN,
// its interface identity and one on-link address pool. Check verifies all
// three against the current system state. Close unblocks Read and Write.
type Uplink interface {
	Device
	Name() string
	Index() int
	Check() error
}

// LANRouteChecker is an L3 device that can verify symmetric forwarding
// in its bound network namespace. The outbound lookup must select the
// named LAN with this index for traffic from the given VIP. Traffic from
// the LAN address to that VIP must return to this device.
type LANRouteChecker interface {
	Index() int
	CheckLANRoutes(name string, index int, vip, target netip.Addr) error
}

// Driver describes a platform driver. Assert its optional opening capabilities as needed.
type Driver interface {
	Name() string
	Detect() Caps
}

// TUNOpener creates layer 3 devices.
type TUNOpener interface {
	OpenTUN(c TunConfig) (Device, error)
}

// TUNFDOpener adopts an open layer 3 packet descriptor. On success the
// device owns fd and closes it on Close. On error the caller retains fd.
// Name and MTU describe the supplied device. The platform owns interface
// configuration. If an os.File owns the descriptor already, pass a
// duplicate.
type TUNFDOpener interface {
	OpenTUNFD(fd int, c TunConfig, o FDOptions) (Device, error)
}

// FDOptions describes the packet format of an inherited TUN descriptor.
// The zero value expects raw IP packets.
type FDOptions struct {
	// PacketInfo enables the four-byte Linux tun_pi or BSD address family header.
	PacketInfo bool
}

// TAPOpener creates layer 2 devices.
type TAPOpener interface {
	OpenTAP(c TapConfig) (Device, error)
}

// Attachers supplies the configured LAN attachments.
type Attachers interface {
	Attachers(iface string) []Attacher
}

// UplinkOpener opens a neighbor proxy port on an existing on-link interface.
type UplinkOpener interface {
	OpenUplink(pool netip.Prefix, iface string) (Uplink, error)
}

// ErrNoDriver is returned when no driver serves the request.
var ErrNoDriver = errors.New("tunx: no packet driver for this platform")

// ErrTooBig reports a packet or frame above the payload limit of the path
// it was written to. Writers that refuse such a packet return an error for
// which errors.Is(err, ErrTooBig) holds.
var ErrTooBig = errors.New("tunx: packet above the path's payload limit")

// ErrProxyOffLink identifies a routed pool or a non-Ethernet interface
// where on-link ARP or ND proxying does not apply.
var ErrProxyOffLink = errors.New("tunx: neighbor proxy not applicable")

// Router installs the routing policy of one interface the program
// created: ranges routed out the interface while the program's own
// (marked) sockets keep the host's routes. On Linux it is a routing table
// of its own and two rules per family that skip marked sockets. macOS and Windows use
// interface-bound transport sockets and host-table routes. It is
// opened per device and closed with it; Close removes everything it
// installed.
type Router interface {
	// Set replaces the installed policy: via ranges go out the interface
	// (through gw4/gw6 for their family when valid, else as device
	// routes), throw ranges fall back to the host's routes.
	Set(version uint64, via, throw []netip.Prefix, gw4, gw6 netip.Addr) (Applied, error)
	// UpdatePolicy replaces the claim's local routing and transport endpoints.
	// Repeat a failed change to finish it under the stricter guard.
	UpdatePolicy(next RoutePolicy) error
	// Routes reads the installed policy back from the system, installs
	// again what someone else removed, and reports it with the host's
	// specific main-table routes that overlap a via range. The
	// caller runs it after a change of the host's network.
	Routes() (RouteCheck, error)
	// Watch follows changes affecting the installed policy as the platform
	// reports them and runs Routes once they settle, handing each check
	// to report, until ctx ends or the router is closed. It
	// returns at once where the platform reports no such events; the
	// check after a change of the host's network stays the caller's.
	Watch(ctx context.Context, report func(RouteCheck, error))
	Close() error
}

// SourceRouter supports preferred sources on policy routes. The policy
// router on Linux implements it.
type SourceRouter interface {
	Router
	SetSourceRoutes(version uint64, via []Route, throw []netip.Prefix, gw4, gw6 netip.Addr) (Applied, error)
}

// SteerRouter is a Router that can also take packets arriving on other
// interfaces. The routes of its own interface do not reach those where the
// host looks up forwarded packets in a scope of their own, as macOS does for
// a shared connection. The router on macOS implements it.
type SteerRouter interface {
	Router
	// Steer replaces the list for this interface, all of it or nothing. A
	// repeated call with the same list verifies it in the system and repairs
	// it; Watch repairs it too. Close withdraws it.
	//
	// While the routes of the host cannot be read, packets keep the way known
	// last, or are dropped where none is known. That is no error of Steer;
	// RouteConfig.Report receives it from Watch.
	//
	// If the process ends without Close, the packets are dropped until the
	// next claim. Another process may release them before, see Retain.
	Steer(list []Steering) error
}

// Steering sends packets arriving on another interface into the interface of
// the router instead of along the routes of the host.
//
// Packets to addresses of the host itself, multicast and link-local ones are
// never part of it, nor are packets within Source. The longest prefix wins
// among the entries, and a route of the host over another interface, other
// than its default route, wins from any destination it is not wider than.
type Steering struct {
	// Interface is where the packets arrive.
	Interface string
	// Source is the range of their senders. It selects the address family.
	Source netip.Prefix
	// Destinations are the ranges to steer, and Exclude what to leave to the
	// host within them.
	Destinations, Exclude []netip.Prefix
	// Gateway is the next hop on the router's interface. Without one the
	// packets are dropped.
	Gateway netip.Addr
	// Inbound sends the answers back to connections that come from the
	// router's interface. Without it they follow the routes of the host.
	Inbound bool
	// Redirects are TCP and UDP ports of the host itself that another listener
	// of it answers for these senders. They end with the process as soon as
	// routedrv.RecoverFailOpen runs, and the port answers as before.
	Redirects []Redirect
	// Retain keeps the packets dropped after the process ended without Close
	// when routedrv.RecoverFailOpen releases the other entries.
	Retain bool
}

// Redirect hands what is sent to one address of the host to a listener at
// another port or address of it. Link-local addresses have no zone: they are
// those of the interface the packets arrive on.
type Redirect struct {
	To, Listener netip.AddrPort
}

func (r Redirect) validate(v4 bool) error {
	for _, a := range [...]netip.AddrPort{r.To, r.Listener} {
		if ip := a.Addr(); !a.IsValid() || a.Port() == 0 || ip.Is4() != v4 || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			return fmt.Errorf("tunx: invalid redirect %v to %v", r.To, r.Listener)
		}
	}
	return nil
}

// Validate checks the entry before any change of the system.
func (s Steering) Validate() error {
	if s.Interface == "" {
		return errors.New("tunx: steering without an interface")
	}
	if !s.Source.IsValid() || s.Source.Addr().Is4In6() || s.Source != s.Source.Masked() {
		return fmt.Errorf("tunx: invalid steering source %v", s.Source)
	}
	v4 := s.Source.Addr().Is4()
	for _, r := range s.Redirects {
		if err := r.validate(v4); err != nil {
			return err
		}
	}
	for _, list := range [...][]netip.Prefix{s.Destinations, s.Exclude} {
		for _, d := range list {
			if !d.IsValid() || d.Addr().Is4In6() || d.Addr().Is4() != v4 {
				return fmt.Errorf("tunx: invalid steering range %v from %v", d, s.Source)
			}
		}
	}
	if g := s.Gateway; g.IsValid() && (g.Is4() != v4 || g.Is4In6() || g.Zone() != "" || g.IsUnspecified()) {
		return fmt.Errorf("tunx: invalid steering gateway %v", g)
	}
	return nil
}

// RouteCheck is what Router.Routes found.
type RouteCheck struct {
	// Version identifies the desired plan at the time of the check.
	Version uint64
	Applied Applied
	// Verified and Throws are the exact routes read back by a SourceRouter.
	// PolicyApplied verifies its rules and transport exceptions independently
	// of individual route failures.
	Verified      []Route
	Throws        []netip.Prefix
	PolicyApplied Applied
	// Restored are the installed ranges that were missing (removed from
	// outside) and are installed again.
	Restored []netip.Prefix
	// Local are specific main-table routes of other interfaces
	// overlapping a via range other than a default
	// route. TunnelLocal can override them.
	Local []netip.Prefix
	// Rules: the policy's rules were missing and are installed again.
	Rules bool
}

// Mark is the firewall mark of the program's own sockets as a routing
// policy matches it: a packet is the program's when its mark & Mask ==
// Value. The program sets Value on its sockets (SO_MARK); Mask keeps the
// bits other software sets on the same packets out of the match.
type Mark struct{ Value, Mask uint32 }

// RoutePriorityCount is the number of consecutive priorities reserved by a policy.
const RoutePriorityCount = 16

// RouteConfig describes one host policy (one network namespace on Linux). Reserve disjoint
// tables and priority bands for independently managed policies.
//
// Table and BlockTable are two different table IDs, and [RoutePriorityCount]
// priorities follow PriorityBase. On macOS and Windows they are only the
// identity of the policy, which has to be unique on the host.
type RouteConfig struct {
	Table, BlockTable uint32
	PriorityBase      uint32
	// OwnerTables reserves the tables of owner routers (Linux), disjoint
	// from Table and BlockTable. Recovery removes every route in them.
	OwnerTables TableRange
	Mark        Mark
	RoutePolicy
	// Report receives guard repairs and errors; a check error equal to the
	// previous one is not reported again until a check succeeds. It may
	// be nil.
	Report func(restored int, err error)
}

// RoutePolicy contains the settings that can change during a claim.
type RoutePolicy struct {
	// TunnelLocal gives tunnel routes precedence over specific host networks.
	TunnelLocal bool
	// TransportPeers identifies the TCP and UDP endpoints that carry the tunnel.
	// Covered endpoints get host route exceptions. macOS and Windows also
	// permit them through the exit guard. Linux uses the socket mark.
	//
	// An endpoint that no uplink of the host reaches has no exception until one
	// does; the rest of the policy applies. Only sockets bound with
	// routedrv.BindSocket stay out of the tunnel meanwhile: they fail, while an
	// unbound one would enter it.
	TransportPeers []netip.AddrPort
	// Listeners are the sockets of this process on which peers that are not
	// known yet may connect. While the exit guard blocks, macOS answers a peer
	// only within a connection that came in to one of them: what such a socket
	// sends first stays blocked. A listener that is taken off the list loses
	// its connections. The guards of Linux and Windows let replies through
	// without this.
	Listeners []Listener
	// LocalNetworks stay reachable outside the tunnel while the exit guard of
	// macOS or Windows blocks, all but port 53 over TCP and UDP there. That
	// guard blocks every network of the host without it. Keep the list up to
	// date with the networks the host is on. The guard of Linux goes by the
	// routes of the host, see TunnelLocal.
	LocalNetworks []netip.Prefix
}

// Listener is a listening socket. An unspecified IPv6 address stands for both
// families.
type Listener struct {
	Addr netip.AddrPort
	UDP  bool
}

// Validate checks the endpoints before an update.
func (c RoutePolicy) Validate() error {
	for _, peer := range c.TransportPeers {
		if !peer.IsValid() || peer.Port() == 0 || peer.Addr().IsUnspecified() || peer.Addr().IsMulticast() || peer.Addr().Zone() != "" || peer.Addr().Is4In6() {
			return fmt.Errorf("tunx: invalid transport peer %v", peer)
		}
	}
	for _, l := range c.Listeners {
		if a := l.Addr; !a.IsValid() || a.Port() == 0 || a.Addr().IsMulticast() || a.Addr().Zone() != "" || a.Addr().Is4In6() {
			return fmt.Errorf("tunx: invalid listener %v", a)
		}
	}
	for _, n := range c.LocalNetworks {
		if !n.IsValid() || n.Bits() == 0 || n != n.Masked() || n.Addr().Is4In6() {
			return fmt.Errorf("tunx: invalid local network %v", n)
		}
	}
	return nil
}

// Validate checks the configuration before a claim or any kernel change.
func (c RouteConfig) Validate() error {
	if err := c.RoutePolicy.Validate(); err != nil {
		return err
	}
	for _, t := range [...]uint32{c.Table, c.BlockTable} {
		switch t {
		case 0, 253, 254, 255:
			return fmt.Errorf("tunx: reserved routing table %d", t)
		}
	}
	if c.Table == c.BlockTable {
		return errors.New("tunx: routing tables must differ")
	}
	if o := c.OwnerTables; o.Count != 0 {
		if o.First == 0 || o.First > math.MaxUint32-(o.Count-1) {
			return errors.New("tunx: invalid owner table range")
		}
		for _, t := range [...]uint32{c.Table, c.BlockTable, 253, 254, 255} {
			if o.Contains(t) {
				return fmt.Errorf("tunx: owner table range holds table %d", t)
			}
		}
	}
	if c.PriorityBase == 0 || c.PriorityBase > math.MaxUint32-(RoutePriorityCount-1) {
		return errors.New("tunx: invalid priority band")
	}
	if c.Mark.Mask == 0 || c.Mark.Value&^c.Mark.Mask != 0 {
		return errors.New("tunx: invalid firewall mark or mask")
	}
	return nil
}

// RouterFunc opens the Router of the interface named name.
type RouterFunc func(name string) (Router, error)

// TableRouterFunc opens a Router of the interface named name whose
// routes live in table, one of RouteConfig.OwnerTables, instead of the
// policy's Table. Owner tables are looked up after the host's specific
// routes and before Table, so their ranges win over Table's and the
// rest falls through. A table has one open Router at a time. Routes
// reads the table back from the system. Close withdraws its routes and
// rule; it may be repeated.
type TableRouterFunc func(name string, table uint32) (Router, error)

// TableRange reserves Count consecutive routing tables from First.
type TableRange struct{ First, Count uint32 }

// Contains reports whether table t is in the range.
func (r TableRange) Contains(t uint32) bool {
	return r.Count != 0 && t >= r.First && t-r.First < r.Count
}

// Guard protects DNS and optionally all host egress. Linux captures DNS with
// routing rules. macOS and Windows block DNS on other interfaces, with
// exceptions for the configured transport peers. On macOS, any process with
// the guard's effective UID can reach those endpoints, including all root
// processes when the guard runs as root.
type Guard interface {
	// SetBlock turns the kill switch on or off while DNS protection
	// stays in place (make before break). A failure leaves the
	// guard as it was.
	SetBlock(on bool) error
	// Close removes everything the guard installed.
	Close() error
}

// GuardFunc opens the exit guard, with the kill switch when block.
type GuardFunc func(block bool) (Guard, error)

// ClaimFunc takes the host claim of the program's routing policy and
// removes what an earlier run left; nothing of the policy is
// installed before it. release ends the claim.
type ClaimFunc func() (release func(), err error)

// RandomMAC generates the locally administered unicast identity used by packet endpoints.
func RandomMAC(rand io.Reader) (net.HardwareAddr, error) {
	mac := make(net.HardwareAddr, 6)
	if _, err := io.ReadFull(rand, mac); err != nil {
		return nil, err
	}
	mac[0] = 0xfe
	return mac, nil
}
