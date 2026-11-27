# tunx

Go interfaces and drivers for virtual network devices, Ethernet frames, and IP routing. Requires Go 1.27.

| Package | What it provides | Platforms |
| --- | --- | --- |
| `tunx` | Packet and frame I/O contracts, attachment capabilities, versioned plans and route policy | All |
| `tundrv` | Native layer 3 devices, MTU changes, interface addresses and routes | Linux, macOS, FreeBSD, OpenBSD, Windows |
| `l2drv` | TAP devices, bridge and macvlan attachments, raw Ethernet neighbor ports | Linux |
| `routedrv` | Route ownership, per-socket host routing, DNS and egress guards | Linux, macOS, Windows (amd64 and arm64) |
| `ifplan` | Reconciliation and readback for addresses and routes on one interface | All |
| `pkt` | Ethernet and IP codecs, MTU handling, DHCPv4, ARP and IPv6 neighbor discovery | All |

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

## Adopt an open TUN descriptor

On Linux, macOS, FreeBSD and OpenBSD, `tundrv.Driver` supports the optional `tunx.TUNFDOpener` interface. Pass a descriptor from the process or service that configured the interface.

```go
func adopt(driver tunx.Driver, fd int, mtu int, packetInfo bool) (tunx.Device, error) {
    opener, ok := driver.(tunx.TUNFDOpener)
    if !ok {
        return nil, tunx.ErrNoDriver
    }
    return opener.OpenTUNFD(fd, tunx.TunConfig{MTU: mtu}, packetInfo)
}
```

On success, the returned device owns the descriptor. Call its `Close` to release it. On error, the caller retains the descriptor. If an `os.File` already owns it, pass a duplicate. `TunConfig.Name` is an optional label and `MTU()` returns the declared MTU. The provider manages link settings, addresses and routes. The returned device exposes packet I/O only.

Set `packetInfo` to match the framing on the supplied descriptor. Use `false` for raw IP, `true` for Linux TUN packet information, and `true` for the four-byte address family on macOS utun, OpenBSD tun and FreeBSD tun with interface headers enabled. Supply one IP packet per read or write, with offload headers disabled. Applications always read and write the IP packet itself.

## Platform setup

Assert `tunx.TUNOpener`, `TAPOpener`, `Attachers` and `UplinkOpener` on a registered driver for the operations you need. Call `Driver.Detect` to inspect host capabilities and the reasons an operation is unavailable. Linux device creation needs `/dev/net/tun` and `CAP_NET_ADMIN`. Raw Ethernet ports also need `CAP_NET_RAW`. macOS assigns the utun name and requires elevated privileges. On FreeBSD and OpenBSD, use root to create a tunnel. Use `tun%d` to allocate an unused unit or `tunN` to request a specific unit. Closing a created device destroys its interface. Windows needs an elevated process and its tunnel DLL. Set `Driver.GUIDNamespace` before the first Windows open to scope stable adapter identities.

On Windows, place `wintun.dll` beside the executable or install it in System32. To embed the signed DLLs when building from a writable checkout, run `scripts/fetch-wintun.sh` there before building. The script verifies the release archive and per-architecture checksums. Include the copied `tundrv/wintun/LICENSE-wintun.txt` when distributing the embedded DLLs.

## Frame ports and routing

Use `l2drv.New` with a `Config` that selects a bridge or macvlan parent. A bridge shares one TAP across attached MAC addresses. Each macvlan address gets a private interface. Choose a prefix of at most six bytes. When recovering a prefix reserved exclusively for your instance, call the driver's `SweepMacvlans` before opening attachments. Recovery uses the link type and alias, including after a rename. `OpenUplink` binds neighbor discovery to an explicitly selected Ethernet link and on-link prefix.

`pkt.ParseFrame` returns a decoded header for the supplied bytes. Pass that header alongside the same frame to helpers such as `Transport`, `GuardDrop` and `FrameNeighbor`. `pkt.NewDHCP` runs over caller-provided frame and lease callbacks. A nil clock uses system time. Supply a `pkt.Clock` to control retransmission and lease deadlines.

## Routing policy

Use one `tunx.RouteConfig` for `routedrv.Claim`, `Router`, `Guard` and `BindSocket`. Reserve two distinct table IDs and 16 consecutive priorities starting at `PriorityBase`. Acquire the claim before opening routers or a guard. Keep the guard active while removing the routes, then close the guard and release the claim. `Claim` cleans up an interrupted run before returning. Use `Recover` when only cleanup is needed.

Open a router by the name of a tunnel you control. `Set` installs a versioned IPv4 and IPv6 plan. `Routes` checks the kernel, repairs missing routes and reports the applied version for each family. `Watch` triggers checks on route changes. A throw prefix follows the host path. More-specific policy prefixes take precedence, with throw winning a tie.

| Behavior | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Capture | Dedicated routing table and policy rules | Main-table routes plus scoped uplink defaults | IP Helper routes and a manual tunnel interface metric |
| Transport socket | `SO_MARK` with the configured value and mask | `IP_BOUND_IF` or `IPV6_BOUND_IF` on the uplink | `IP_UNICAST_IF` or `IPV6_UNICAST_IF` on the uplink |
| Exit guard | Routing rules for DNS and an unreachable table for the kill switch | PF filter anchor per claim | IPv4 and IPv6 WFP outbound connect filters in a dynamic session |
| Crash recovery | Abstract Unix socket claim and a sweep of both reserved tables | Locked journal under `/var/run`, native route markers and the reserved PF anchor | Global named claim, machine registry journal and automatic WFP session cleanup |
| Managed dummy links | Available | Unavailable | Unavailable |

On Linux, reuse one router factory for devices sharing rules. The claim coordinates cooperating processes in the network namespace. Recovery compares the complete rule selectors before deletion and reports ambiguous priorities.

On macOS and Windows, reserve the policy IDs host-wide. Open one guard per claim. The driver records each route's destination, interface, gateway and native marker before installation. It builds CIDRs around throw ranges and local routes, and leaves the physical default available to bound sockets. With `TunnelLocal`, the router can override specific host networks. A conflicting foreign host route that cannot be overridden exclusively produces an error. Windows uses interface metric 1 while that family has an active plan and restores the previous automatic or manual setting on removal. Route and interface metrics apply to the whole host routing compartment.

Set `TransportPeers` to the numeric TCP or UDP endpoints that carry the tunnel. The native guards allow loopback, the claimed tunnel interfaces and these transport exceptions. macOS matches the guard process's effective user ID for the exceptions. Windows matches its executable. DNS over TCP or UDP port 53 that would leave elsewhere is blocked. Enabling the kill switch also blocks other host egress, including access to the physical LAN. Linux identifies exceptions with the socket mark and can route DNS through the tunnel before the normal prefix lookup.

For macOS, enable PF and configure `anchor "tunx/*"` as the first filter rule. Reserve that subtree for the library. Keep physical uplinks subject to PF and use interface-bound states for stateful pass rules on tunnel interfaces. PF evaluates existing states before filter rules. Guard activation checks for conflicting live states and returns an error if they would bypass the requested policy. The library replaces and flushes its child anchor. On Windows, WFP replaces both families' filters in a transaction and releases them when the process or guard closes.

Set the dialer's control hook before connecting the tunnel transport. Supply the index of the physical uplink on macOS and Windows. Linux uses the configured mark.

```go
cfg := tunx.RouteConfig{
    Table: 100, BlockTable: 101, PriorityBase: 18000,
    Mark: tunx.Mark{Value: 1, Mask: 1},
    TransportPeers: []netip.AddrPort{peer},
}
dialer := net.Dialer{
    Control: func(network, _ string, raw syscall.RawConn) error {
        return routedrv.BindSocket(cfg, network, uplink.Index, raw)
    },
}
```

The complete claim, guard, router and dialer lifetime is shown in the [router example](routedrv/example_test.go).

## Tests

Run `go test -race -timeout=120s ./...`. Linux tests that create devices or modify routing tables create private network namespaces. To exercise these paths, run with namespace privileges, network administration capabilities and access to the TUN device. The elevated routing CI job runs on disposable macOS and Windows runners. It exercises device creation, route readback and repair, guard replacement and cleanup after process exit. The privileged routing test requires `TUNX_PRIVILEGED_CI=1`. CI runs the FreeBSD and OpenBSD tests inside native virtual machines, including the privileged TUN tests. To run those tests on either BSD, build with `go test -c -o tundrv.test ./tundrv` and run `sudo ./tundrv.test -test.v -test.timeout=90s`.
