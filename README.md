# tunx

Go interfaces and drivers for virtual network devices, Ethernet frames, and IP routing. Requires Go 1.27.

| Package | What it provides | Platforms |
| --- | --- | --- |
| `tunx` | Packet and frame I/O contracts, attachment capabilities, versioned plans and route policy | All |
| `tundrv` | Native layer 3 devices, MTU changes, interface addresses and routes | Linux, macOS, FreeBSD, OpenBSD, Windows |
| `l2drv` | TAP devices, bridge and macvlan attachments, raw Ethernet neighbor ports | Linux |
| `routedrv` | Route ownership, per-socket host routing, DNS and egress guards | Linux, macOS, Windows (amd64 and arm64) |
| `l2switch` | Learning Ethernet switch between one LAN attachment and isolated per-owner channels, with MAC limits, broadcast limits and an address policy | All |
| `ifplan` | Reconciliation and readback for addresses and routes on one interface | All |
| `pkt` | Ethernet and IP codecs, MTU handling, DHCPv4 codecs, ARP and IPv6 neighbor discovery | All |
| `lanlease` | SLAAC selection, router and prefix lifetimes, duplicate address detection and DHCPv4 acquisition and renewal | All |
| `linkbinding` | Versioned address offers, readback and acknowledgement between the two ends of a virtual interface | All |
| `wgbind` | WireGuard `conn.Bind` on one explicit local address over a caller-supplied listen function | All |

The separate [userspace IP stack module](netstack/README.md) provides packet
and transport endpoints without a host interface.

## Open a packet device

```go
package example

import (
    "errors"
    "net/netip"

    "github.com/djylb/tunx"
    "github.com/djylb/tunx/tundrv"
)

func configure(addr netip.Prefix) (err error) {
    var driver tundrv.Driver
    dev, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
    if err != nil {
        return err
    }
    defer func() { err = errors.Join(err, dev.Close()) }()

    plan, ok := dev.(tunx.Configurable)
    if !ok {
        return tunx.ErrNoDriver
    }
    _, err = plan.Configure(1, []netip.Prefix{addr}, nil)
    return err
}
```

`Read` and `Write` transfer one IP packet on a TUN or one Ethernet frame on a TAP. Supply a read buffer large enough for the configured MTU and its link header. A TUN or raw Ethernet port consumes an oversized packet and returns `0, io.ErrShortBuffer`. TUN MTUs range from 576 to 65535, subject to platform limits. A reader and writer can run concurrently. Closing the device releases its interface and unblocks the reader.

`Configure` accepts the complete desired address and route lists. Start at version 1 and increment for each new plan. Reuse the same version to retry a partial installation. The returned `Applied.V4` and `Applied.V6` report which families the driver verified. Routes use masked network prefixes. Interface addresses retain their host bits. An empty plan removes previously owned entries. Routes are installed exclusively, and a conflicting route produces an error.

Pass a `[]tunx.Route` for the routes. Each route has a destination `Dst` and an optional preferred source address `Src`. Use `tunx.DirectRoutes` to turn a list of prefixes into routes without explicit sources. On Linux, set `Src` to a local address of the destination's family and include that address in the device plan when the device owns it. Linux installs it as `RTA_PREFSRC` and verifies it on readback. A `tunx.SourceDevice` also exposes `ReadConfig` for checking individual addresses and routes. Drivers without preferred-source support return an error matching `errors.ErrUnsupported` when a source is requested.

A Linux policy router also implements `tunx.SourceRouter`. Use `SetSourceRoutes` to specify sources for its device routes. `Router.Routes` reports the verified entries and policy rules.

## Switch a live TUN plan

On Linux, macOS and Windows, a device from `tundrv.Driver.OpenTUN` implements
`tunx.Switcher`. Keep the device, packet pumps and sockets open. Use a stable
source name for each connection sharing the device. For example, pass the
local network prefixes to keep on the host when the LAN switch is on.

```go
func update(dev tunx.Device, version uint64, addr netip.Prefix,
    via, local []netip.Prefix, dns []netip.Addr, keepLAN bool) error {
    sw, ok := dev.(tunx.Switcher)
    if !ok {
        return errors.ErrUnsupported
    }
    p := tunx.Plan{
        Source:    "work",
        Addresses: []netip.Prefix{addr},
        Routes:    tunx.DirectRoutes(via),
        DNS:       dns,
    }
    if keepLAN {
        p.Exclude = local
    }
    _, err := sw.Switch(version, p)
    return err
}
```

Each plan replaces that source's complete contribution. Omitted sources
stay in effect. Submit several plans together to transfer ownership in one
commit, for example `sw.Switch(version, tunx.Plan{Source: "work"}, home)`
withdraws work and installs home. Name a source only once per call. Use one
increasing version sequence per device, starting at 1. Retry a failed switch
with the same version. The first switch replaces any previous `Configure`
plan. Withdraw all sources before using `Configure` again.

Identical addresses and routes remain until their last source withdraws.
Exclusions subtract all matching destinations from that source's direct
routes. The driver splits the default route into more specific prefixes so
the host default stays installed. Supply the current local ranges again
when the LAN changes. The separate `Router`, transport exceptions and
egress guard retain their own policies. An exclusion only removes coverage
from this interface plan.

Different masks for the same address, preferred sources for the same
destination, withdrawal of an address still required as a preferred
source, incompatible DNS lists, and exclusions that overlap another
source's effective route or a connected subnet produce a
`*tunx.ConflictError` before any change. Inspect `Source`, `Other` and
`Item` and resubmit the affected sources together. Use `ifplan.Merge` to
preview a complete set of sources or build a plan for a platform-owned VPN.

### Commit and rollback

All three systems expose separate operations for addresses, routes and
DNS. The driver serializes commits, adds and verifies new paths, updates
DNS, then removes obsolete routes and addresses. It verifies both families
before publishing the source plans. The kernel and other processes can
observe intermediate states. Existing connections can keep using retained
addresses and paths throughout the switch. Withdrawing a connection's own
address or changing its reachability can still end that connection.

An operation or readback failure runs the recorded inverses in reverse
order and verifies restoration. The result has both versions zero on
failure. Use `errors.AsType[*tunx.SwitchError](err)` to inspect `Operation`
and `Err`. A non-nil `Rollback` means restoration failed or could not be
verified. Reconcile with a fresh switch before relying on the old state.
On success both fields of `Applied` equal the submitted version.

| Platform | Interface and routes | DNS servers |
| --- | --- | --- |
| Linux | Namespace-bound rtnetlink, with native replacement for a preferred-source change. The TUN enables IPv4 secondary promotion to support changing addresses in one subnet. | systemd-resolved link API on the system bus. The daemon must share the TUN network namespace and its namespace must be readable through procfs. |
| macOS | Address ioctls and the routing socket on the existing utun | A supplemental resolver in the SystemConfiguration dynamic store via `scutil` |
| Windows | IP Helper on the existing Wintun adapter | `SetInterfaceDnsSettings` on Windows 10 build 19041 or newer, preserving server order within each address family |

DNS is optional. Plans without DNS on a device with no managed servers
need no resolver service. Nonempty lists must agree across sources. The
driver refuses to overwrite a pre-existing server list, clears its own
servers on final withdrawal or close, and leaves resolver selection to the
OS. Supply routes to reach the servers if needed.

## Adopt an open TUN descriptor

On Linux, macOS, FreeBSD and OpenBSD, `tundrv.Driver` supports the optional `tunx.TUNFDOpener` interface. Pass a descriptor from the process or service that configured the interface.

```go
func adopt(driver tunx.Driver, fd int, mtu int, packetInfo bool) (tunx.Device, error) {
    opener, ok := driver.(tunx.TUNFDOpener)
    if !ok {
        return nil, tunx.ErrNoDriver
    }
    return opener.OpenTUNFD(fd, tunx.TunConfig{MTU: mtu}, tunx.FDOptions{PacketInfo: packetInfo})
}
```

On success, the returned device owns the descriptor. Call its `Close` to release it. On error, the caller retains the descriptor. If an `os.File` already owns it, pass a duplicate. `TunConfig.Name` is an optional label and `MTU()` returns the declared MTU. The provider manages link settings, addresses and routes. The returned device exposes packet I/O only.

Set `packetInfo` to match the framing on the supplied descriptor. Use `false` for raw IP, `true` for Linux TUN packet information, and `true` for the four-byte address family on macOS utun, OpenBSD tun and FreeBSD tun with interface headers enabled. Supply one IP packet per read or write, with offload headers disabled. Applications always read and write the IP packet itself.

## Platform setup

Assert `tunx.TUNOpener`, `TAPOpener`, `Attachers` and `UplinkOpener` on a registered driver for the operations you need. Call `Driver.Detect` to inspect host capabilities and the reasons an operation is unavailable. Linux device creation needs `/dev/net/tun` and `CAP_NET_ADMIN`. Raw Ethernet ports also need `CAP_NET_RAW`. macOS assigns the utun name and requires elevated privileges. On FreeBSD and OpenBSD, use root to create a tunnel. Use `tun%d` to allocate an unused unit or `tunN` to request a specific unit. Closing a created device destroys its interface. Windows needs an elevated process and its tunnel DLL. Set `Driver.GUIDNamespace` before the first Windows open to scope stable adapter identities.

On Windows, place `wintun.dll` beside the executable or install it in System32. To embed the signed DLLs when building from a writable checkout, run `scripts/fetch-wintun.sh` there before building. The script verifies the release archive and per-architecture checksums. Include the copied `tundrv/wintun/LICENSE-wintun.txt` when distributing the embedded DLLs.

## Frame ports and routing

Use `l2drv.New` with a `Config` that selects a bridge or macvlan parent. A bridge shares one TAP across attached MAC addresses. Each macvlan address gets a private interface. Choose a prefix of at most six bytes. When recovering a prefix reserved exclusively for your instance, call the driver's `SweepMacvlans` before opening attachments. Recovery uses the link type and alias, including after a rename. `OpenUplink` binds neighbor discovery to an explicitly selected Ethernet link and on-link prefix.

`pkt.ParseFrame` returns a decoded header for the supplied bytes. Pass that header alongside the same frame to helpers such as `Transport`, `GuardDrop` and `FrameNeighbor`.

## LAN addresses

Lifetimes are durations: take every time of a link from one `lanlease.NewClock(clock)`, which counts the sleep of the machine and ignores changes of the wall clock. Its times compare only with each other. `Clock.Wall` converts a deadline to wall time, to show it or to offer it through `linkbinding`; offer it again after the wall clock was set.

Use `lanlease.NewDHCPRunner(clock, cfg)` to run DHCPv4 in a dedicated goroutine. Supply `OnSend` and `OnLease` and call `Run(ctx)` once. The runner uses `crypto/rand` for transaction IDs unless you supply `NextXID`. From the receive loop, pass each frame to `Deliver(b, frame)` and stop processing it if consumed. The queue holds eight replies and discards new arrivals when full. Signal link availability with `LinkUp()`. Cancel the context to stop the timer and withdraw any lease. Use `FinishLease` to send a release or decline.

To drive DHCPv4 in your own event loop, create a client with `lanlease.NewDHCP(lanlease.DHCPConfig{...})`. Supply `NextXID` for fresh transaction IDs, `OnSend` to transmit frames and `OnLease` to receive lease changes. Call `Advance(now)` to start discovery and at each nonzero `Deadline()`. Pass accepted input from `ParseReply` to `Receive(now, input)`, and call `LinkUp(now)` when frame transmission becomes available. Recheck the deadline after each event. `Close` withdraws the lease on shutdown. `FinishLease` sends a release or decline when the caller gives up an address.

`lanlease.Monitor` keeps the addresses of one station on an exclusively owned Ethernet port. Create it with `lanlease.New` and drive it from the port's event loop: pass `DHCPClient` lease changes to `DHCP`, update `Monitor.SLAAC()` with each verified router advertisement and pass the result to `SetSLAAC`, and pass parsed neighbor frames to `Neighbor`. Call `Advance` at `Deadline` and recheck the deadline after every call. A new address is reserved and probed before `Config.OnChange` receives it; a conflict drops the candidate and declines its DHCP lease. Every method takes the current time from the caller, normally `Clock.Now()`. Its callbacks are `OnCheck`, `OnReserve`, `OnFinish` (which matches `DHCPClient.FinishLease` and its `lanlease.LeaseEnd`) and `OnChange`. A failed reservation closes the monitor with `ErrConflict`. `RouterSolicitation` builds the initial solicitation, and `ProbeConfig.Start` probes static addresses on its own.

When the host configures IPv6 addresses itself, keep a zero-value `lanlease.RATracker` per link and serialize access. Pass verified router advertisements to `Learn` and discard any per-prefix state for the returned restarts. Use `Router` and `Prefix` to read deadlines and `OnLink` to append active routes. Pass address observations to `Record` with true for preferred addresses. A withdrawn prefix remains tracked while the host lists a matching address. After each update and at each deadline, call `Advance(now, canObserve)` and schedule its next nonzero result. With observation enabled it requests another check in one second while duplicate address detection is pending.

## Link address binding

`linkbinding` coordinates the IP addresses on the two ends of a virtual network interface. A provider offers a versioned configuration. The peer installs the addresses and gateways, reads them back and acknowledges the version. The provider echoes the acknowledgement. Each end then admits packets only on the confirmed addresses.

```go
source := func(context.Context) (linkbinding.Snapshot, error) {
    return linkbinding.Snapshot{
        Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24")},
    }, nil
}
provider, err := (linkbinding.Provider{}).Serve(ctx, toPeer, source)
if err != nil {
    return err
}
defer provider.Close()

client, err := (linkbinding.Client{}).Attach(ctx, toProvider, linkbinding.IPDevice(dev))
if err != nil {
    return err
}
defer client.Close()
```

At each end, the transport reader passes every control message to `Receive` in order. Before forwarding a packet, compare its local address with `binding.Path(linkbinding.FamilyOf(ip)).Address.Addr()`; a zero prefix denies the family. Use `Preferred` to select an address for a new flow. The package example drives the complete exchange.

- A `Snapshot` carries at most one address and gateway per family, the IPv4 address authority (`Server`) and optional DNS servers. Deadlines are `time.Time` values and the zero time is infinite. They travel as whole Unix seconds up to 2^62, so peers need comparable clocks. Deadlines are rounded down to whole seconds, so a change within one second keeps the version.
- `Compose` merges independently sourced parts, such as static host prefixes and the `lanlease` DHCPv4 and SLAAC leases. Each part must be valid alone, and an address family may appear in only one part.
- Call `Provider.Refresh` after the address source changes. Equal snapshots keep the current version.

`Signal` sends one `Message` on an authenticated, ordered channel and honors its context. The transport owns framing and session identity; use a fresh channel for a new session. `Message.MarshalBinary` writes `ReceiptKind` (0) and the eight-byte big-endian `Version`, or `OfferKind` (1), the version and the full snapshot. The codec uses no other first byte, so a transport can carry its own messages on the same channel. A transport may also carry offers in its own handshake and build the `Message` itself. The first version defaults to a fresh random generation (`NewVersion`).

A `Device` installs a complete `Plan` and verifies it. IP devices (`tunx.L3`) receive host prefixes; Ethernet devices (`tunx.L2`) receive subnet prefixes and gateways. `IPDevice` adapts an exclusively owned `tunx.Configurable`; platform-managed interfaces supply their own `Install` and `Verified` callbacks. A successful readback includes removal of obsolete addresses and routes in both families.

A changed address, gateway or IPv4 authority loses its previous grant before installation. A shorter lifetime applies at once; an extension takes effect after confirmation. The other family keeps its earlier confirmed version. Failed readback and a missing echo are retried within the confirmation window. Each end sets its own `Config`: one second between retries and `DefaultTimeout` (fifteen seconds) to confirm by default. A timeout withdraws the pending addresses and, with no surviving family, closes the binding. Setting the wall clock changes neither time.

Address deadlines are wall times. `Path` checks them on every call. The client also removes an expired address from the device, within a minute if the deadline passed while the machine slept or because the wall clock was set. To do it at once, pass a shared `timeshim.NewAlarms(nil, nil)` as `Config.Clock` of the bindings and call `timeshim.Wake` on it when the machine wakes up.

`Client.OnChange` publishes the confirmed configuration and `Client.OnRetryError` reports install and readback errors. `Path` is safe to call concurrently, including from callbacks. Callbacks run serially and must not call a mutating binding method. `Close` cancels in-flight signal writes, stops timers and withdraws the device plan; check its result to detect a failed withdrawal. Context cancellation also cleans up. `Done` closes when cleanup finishes and `Err` reports the cause.

## Routing policy

Use one `tunx.RouteConfig` for `routedrv.Claim`, `Router`, `Guard` and `BindSocket`. Reserve two distinct table IDs and 16 consecutive priorities starting at `PriorityBase`. Acquire the claim before opening routers or a guard. Keep the guard active while removing the routes, then close the guard and release the claim. `Claim` cleans up an interrupted run before returning. Use `Recover` when only cleanup is needed, or `RecoverWithin` when other programs have moved into some of the tables on Linux.

Open a router by the name of a tunnel you control. `Set` installs a versioned IPv4 and IPv6 plan. `Routes` checks the kernel, repairs missing routes and reports the applied version for each family. `Watch` triggers checks on route changes. A throw prefix follows the host path. More-specific policy prefixes take precedence, with throw winning a tie.

| Behavior | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Capture | Dedicated routing table and policy rules | Main-table routes plus scoped uplink defaults | IP Helper routes and a manual tunnel interface metric |
| Transport socket | `SO_MARK` with the configured value and mask | `IP_BOUND_IF` or `IPV6_BOUND_IF` on the uplink | `IP_UNICAST_IF` or `IPV6_UNICAST_IF` on the uplink |
| Exit guard | Routing rules for DNS and an unreachable table for the kill switch | PF filter anchor per claim | IPv4 and IPv6 WFP outbound connect filters in a persistent provider and sublayer |
| Crash recovery | Abstract Unix socket claim and a sweep of both reserved tables | Locked journal under `/var/run`, native route markers and the reserved PF anchor | Global named claim, machine registry journal and recovery of persistent WFP filters by provider and sublayer |
| Managed dummy links | Available | Unavailable | Unavailable |

On Linux, routers under one claim share the policy rules and a single guard. The claim coordinates cooperating processes in the network namespace. Recovery compares the complete rule selectors before deletion and reports ambiguous priorities.

On Linux, `OwnerTables` reserves further tables for independently owned route sets on shared tunnels. `routedrv.TableRouter` opens a router in one of them. Owner tables precede `Table`. Specific host routes take priority over both unless `TunnelLocal` is enabled. Each one reads back, repairs and withdraws only its own routes, and `Close` may be repeated. Recovery sweeps every reserved owner table.

On macOS and Windows, reserve the policy IDs host-wide. Open one guard per claim. The driver records each route's destination, interface, gateway and native marker before installation. It builds CIDRs around throw ranges and local routes, and leaves the physical default available to bound sockets. With `TunnelLocal`, the router can override specific host networks. A conflicting foreign host route that cannot be overridden exclusively produces an error. Windows uses interface metric 1 while that family has an active plan and restores the previous automatic or manual setting on removal after checking the interface GUID. Route and interface metrics apply to the whole host routing compartment.

Set `TransportPeers` to the numeric TCP or UDP endpoints that carry the tunnel. The native guards allow loopback, the claimed tunnel interfaces and these transport exceptions. macOS matches the guard process's effective user ID for the exceptions. Windows matches its executable. DNS over TCP or UDP port 53 that would leave elsewhere is blocked. Enabling the kill switch also blocks other host egress, including access to the physical LAN. Linux identifies exceptions with the socket mark and can route DNS through the tunnel before the normal prefix lookup.

On macOS the guard inserts `anchor "tunx/*"` as the first PF filter rule, ahead of the host ruleset, and restores it if a ruleset reload drops it; the hook stays in place, empty, after cleanup; reserve that subtree for the library. The guard acquires a PF enable reference and releases it on cleanup. Keep physical uplinks subject to PF and use interface-bound states on tunnel interfaces. Guard activation removes conflicting outbound states, preserving inbound states and connections to transport peers. The kill switch allows IPv6 router and neighbor discovery (ICMPv6 types 133–136), DHCPv4 and DHCPv6. On Windows, a filter change at the outbound ALE connect layers reauthorizes established flows on their next packet. Both families switch in one WFP transaction. The filters survive process exit until `Claim` or `Recover` removes them.

On macOS and Windows, run `Router.Watch` for the lifetime of the active routing policy. It also checks the guard and calls `RouteConfig.Report` after a repair or on error. Releasing a native claim withdraws the routes, restores interface settings and closes the guard. If route cleanup fails, the journal and guard survive for recovery.

Every transport socket needs `BindSocket`, including TCP connections, connected UDP, unconnected packet sockets and sockets opened after reconnecting. Install the control hook on both `net.Dialer` and `net.ListenConfig` before creating sockets. For sockets created directly, use their raw connection before connecting or sending. Supply the physical interface index on macOS and Windows. Linux uses the configured mark.

A via prefix covering a transport peer automatically gets an IPv4 /32 or IPv6 /128 exception. macOS and Windows pin the endpoint to the original interface and next hop. Linux installs a host throw route that resumes lookup through the original gateway and follows gateway changes.

```go
cfg := tunx.RouteConfig{
    Table: 100, BlockTable: 101, PriorityBase: 18000,
    Mark: tunx.Mark{Value: 1, Mask: 1},
    TransportPeers: []netip.AddrPort{peer},
}
control := func(network, _ string, raw syscall.RawConn) error {
    return routedrv.BindSocket(cfg, network, uplink.Index, raw)
}
dialer := net.Dialer{Control: control}
listener := net.ListenConfig{Control: control}
```

The complete claim, guard, router and dialer lifetime is shown in the [router example](routedrv/example_test.go).

### Updating a running claim

Call `router.UpdatePolicy(next)` on any router or `routedrv.UpdatePolicy(cfg, next)` even before opening a router. Both replace the complete `tunx.RoutePolicy` for all current and future routers and the guard. Keep the original `cfg` for claim lookups and track the latest policy separately. A nil peer list clears all endpoints.

```go
next := cfg.RoutePolicy
next.TunnelLocal = true
if err := routedrv.UpdatePolicy(cfg, next); err != nil {
    return err
}
```

With `TunnelLocal` enabled, tunnel routes take precedence over specific host networks. Disabling it restores local route precedence. Linux also removes or restores the kill switch's local exception. The macOS and Windows kill switches continue to block physical LAN access in either mode. A native host route that cannot be overridden causes an error.

A local routing change temporarily blocks other physical egress, even with only DNS protection or no guard. Allow for an interruption of unrelated connections. Loopback and the tunnel's own transport remain available. Linux exempts marked sockets. On macOS and Windows, register the transport endpoints and bind the sockets before changing the policy. The driver restores the requested guard mode after checking both families on every router. If endpoints change, it stages both sets of paths before switching permissions and withdrawing old paths.

Invalid settings fail before any changes. A failed peer change attempts to restore the previous peers and returns any rollback errors. If a local routing change is interrupted, keep the claim open and repeat the same update. The error reports whether the strict guard is in place or protection could not be confirmed. A successful repeat of an already applied policy does nothing.

Linux changes IPv4 and IPv6 rules separately. Both families must be protected before routes change, and both route plans must pass verification before either family can reopen. If releasing the guard fails, one family may already have started using the verified policy. The driver reports a possible partial release and attempts to block both families again.

## Tests

Build the privileged switch tests on Linux and run the live TCP and
preferred-source cases in private network namespaces.

```sh
go test -race -tags integration -c -o tundrv.test ./tundrv
sudo ./tundrv.test -test.v -test.timeout=30s -test.run '^TestSwitch(LiveTCP|PreferredSource)$'
```

To exercise real DNS changes, use a disposable system with a running
systemd-resolved in the test namespace. Run
`sudo env TUNX_PRIVILEGED_CI=1 ./tundrv.test -test.v -test.timeout=30s -test.run '^TestSwitchDNS$'`.
The same build tag and environment variable enable the DNS test on
elevated macOS and Windows runners.

Run `go test -race -timeout=120s ./...`. Linux tests that create devices or modify routing tables create private network namespaces. To exercise these paths, run with namespace privileges, network administration capabilities and access to the TUN device. The elevated routing CI job runs on disposable macOS and Windows runners. It exercises device creation, route readback and repair, guard replacement and cleanup after process exit. The privileged routing test requires `TUNX_PRIVILEGED_CI=1`. CI runs the FreeBSD and OpenBSD tests inside native virtual machines, including the privileged TUN tests. To run those tests on either BSD, build with `go test -c -o tundrv.test ./tundrv` and run `sudo ./tundrv.test -test.v -test.timeout=90s`.

### Batch packet I/O

A TUN device can be used as a `tunx.BatchDevice`. Allocate `BatchSize()`
buffers, reserve `tunx.Headroom` bytes at the start of each, and reuse the
buffers and the lengths slice across calls. On native devices, reading into
a full batch with at least `max(MTU, 1500) + 64` bytes after the headroom uses
the caller's buffers directly when there are no pending packets. Consume only
`bufs[i][tunx.Headroom : tunx.Headroom+sizes[i]]` for `i < n`.

Build the write slices from those packet lengths. For TCP or UDP writes on
Linux, leaving spare capacity after each packet lets the driver coalesce
eligible segments into the original backing arrays. Use separate, reusable
slice headers for writes and restore their lengths and order after each call.
Check `Offload()` on the opened device before choosing batch sizes and buffer
capacities for your workload. Process the first `n` packets from a read before
handling its error. On a write error, check the reported count and avoid
retrying the batch blindly, since additional packets may already have been sent.

Inherited descriptors report `BatchSize() == 1` and zero offload flags. A
non-empty batch read receives at most one IP packet. Each IP packet can be up
to 65,535 bytes, excluding any packet information header. An oversized read
or a packet that cannot fit in the supplied buffer is discarded with
`io.ErrShortBuffer`. Batch writes validate all payload lengths before sending,
then send in order and stop at the first error. The returned count is the
number of packets fully written.

For a throughput estimate on a Linux target with private network namespaces
and `/dev/net/tun`, run the TCP bridge benchmark as a user with permission to
create and configure TUN interfaces:

```sh
go test ./tundrv -run '^$' -bench BenchmarkBatchTCPInNetns -benchmem
```
