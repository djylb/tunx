# tunx

Go interfaces and drivers for virtual network devices, Ethernet frames, and IP routing. Requires Go 1.27.

| Package | What it provides | Platforms |
| --- | --- | --- |
| `tunx` | Packet and frame I/O contracts, attachment capabilities, versioned plans and route policy | All |
| `tundrv` | Native layer 3 devices, MTU changes, interface addresses and routes | Linux, macOS, FreeBSD, OpenBSD, Windows |
| `l2drv` | TAP devices, bridge and macvlan attachments, raw Ethernet neighbor ports | Linux |
| `routedrv` | Routing table ownership, marked-socket policies and egress guards | Linux |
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

For policy routing, provide the same `tunx.RouteConfig` to `routedrv.Claim`, `Router` and `Guard`. Reserve two distinct tables and 16 consecutive priorities starting at `PriorityBase`, disjoint from other policies. Recovery matches each rule's complete selectors and table, and clears routes in both dedicated tables. When a preceding foreign rule would also match a kernel delete request, recovery preserves both rules and reports the priority.

The claim uses a Linux abstract Unix socket named for the priority band. It coordinates cooperating processes in the same network namespace. Other processes there can occupy the socket name and privileged peers can change routing state. Call `routedrv.Claim` before installation, hold the claim while the policy is active, and release it after closing the routers and guards. Handle factory errors, including `tunx.ErrNoDriver` on unsupported platforms. Reuse one factory from `routedrv.Router` for interfaces that share a table and its rules. `Router.Set` installs a versioned plan. `Router.Watch` reports changes and repairs in the bound network namespace.

`pkt.ParseFrame` returns a decoded header for the supplied bytes. Pass that header alongside the same frame to helpers such as `Transport`, `GuardDrop` and `FrameNeighbor`. `pkt.NewDHCP` runs over caller-provided frame and lease callbacks. A nil clock uses system time. Supply a `pkt.Clock` to control retransmission and lease deadlines.

## Tests

Run `go test -race -timeout=120s ./...`. Linux tests that create devices or modify routing tables create private network namespaces. To exercise these paths, run with namespace privileges, network administration capabilities and access to the TUN device. macOS and Windows have native driver tests for hosts with the required privileges. CI runs the FreeBSD and OpenBSD tests inside native virtual machines, including the privileged TUN tests. To run those tests on either BSD, build with `go test -c -o tundrv.test ./tundrv` and run `sudo ./tundrv.test -test.v -test.timeout=90s`.
