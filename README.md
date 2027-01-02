# tunx

**Creates virtual network interfaces from Go and sets their addresses, routes and DNS servers, with the same code on Linux, macOS, Windows and BSD.**

A VPN client or a tunnel gets its packets from a virtual interface (TUN for IP packets, TAP for Ethernet frames). Opening one is easy. Then come the addresses, the routes, the DNS servers, and the question how your own connection to the server stays out of the tunnel, all of it different on each system.

Use it when:

- you write a VPN client or an overlay network, and want to read and write IP packets of the machine;
- all traffic should go through your tunnel, except the connection that carries it, and nothing should leak when the tunnel drops;
- remote machines should be part of a LAN, on a bridge or with addresses of their own;
- a program without privileges needs an IP stack of its own.

It is not a VPN: there is no encryption, no protocol and no peer in it. If only programs under your control use the tunnel, a SOCKS proxy or a plain `net.Listener` needs no privileges and no driver.

What sets it apart from a TUN library plus calls to `ip`, `route` and `netsh`:

- No commands for addresses and routes. It talks to the kernel, and reads back what it installed before it reports success.
- A plan is the complete wanted state. Changing it on a live device touches only the difference, so connections over what stays go on.
- Several connections can share one device, each with a plan of its own. Contradictions are refused before anything changes.
- Split routing, a kill switch and DNS protection come with a journal: the next start removes what a crash left behind.
- Batched reads and writes use the segmentation offloads of Linux.

```sh
go get github.com/djylb/tunx
```

Requires Go 1.27.

## Read the packets for a network

The host sends everything for `network` to this program:

```go
network := netip.MustParsePrefix("198.51.100.0/24")
var driver tundrv.Driver
dev, err := driver.OpenTUN(tunx.TunConfig{Name: "tun%d", MTU: 1400})
if err != nil {
	panic(err)
}
defer func() { _ = dev.Close() }()

conf, ok := dev.(tunx.Configurable)
if !ok {
	panic(tunx.ErrNoDriver)
}
addrs := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
if _, err = conf.Configure(1, addrs, []tunx.Route{{Dst: network}}); err != nil {
	panic(err)
}

buf := make([]byte, 1500)
for {
	n, err := dev.Read(buf)
	if err != nil {
		panic(err)
	}
	fmt.Printf("IPv%d packet, %d bytes\n", buf[0]>>4, n)
}
```

To answer, write an IP packet with `dev.Write`. The program needs the privileges to create devices: root, `CAP_NET_ADMIN` on Linux, or an elevated process on Windows.

To change addresses and routes later, call `Configure` again with a higher version. On Linux, macOS and Windows, use `Switch` with a `tunx.Plan` for shared devices or DNS settings. Closing the device unblocks reads and removes the interface.

## Send all traffic through the tunnel

Package `routedrv` does this in three steps, and in this order:

1. `Claim` takes the ownership of the rules and cleans up after an earlier crash.
2. `Guard` holds back DNS, and with the kill switch everything else, that would pass the tunnel.
3. `Router` sends the traffic into the tunnel.

Give every socket that carries the tunnel the control of `routedrv.BindSocket`. Without it the tunnel would run through itself. The [package documentation](https://pkg.go.dev/github.com/djylb/tunx/routedrv) says what is installed on each system.

## Packages

| You want | Package | Systems |
| --- | --- | --- |
| the interfaces and plans that all others share | [`tunx`](https://pkg.go.dev/github.com/djylb/tunx) | all |
| a TUN device | [`tundrv`](https://pkg.go.dev/github.com/djylb/tunx/tundrv) | Linux, macOS, FreeBSD, OpenBSD, Windows |
| split or full tunnel routing, a kill switch | [`routedrv`](https://pkg.go.dev/github.com/djylb/tunx/routedrv) | Linux, macOS, Windows |
| a TAP device, a port on a bridge or a macvlan | [`l2drv`](https://pkg.go.dev/github.com/djylb/tunx/l2drv) | Linux |
| to connect many remote machines to one LAN | [`l2switch`](https://pkg.go.dev/github.com/djylb/tunx/l2switch) | all |
| an address on a LAN from DHCP or SLAAC | [`lanlease`](https://pkg.go.dev/github.com/djylb/tunx/lanlease) | all |
| to hand addresses to the other end of a tunnel | [`linkbinding`](https://pkg.go.dev/github.com/djylb/tunx/linkbinding) | all |
| to read and build Ethernet, IP, ARP and DHCP packets | [`pkt`](https://pkg.go.dev/github.com/djylb/tunx/pkt) | all |
| WireGuard on one local address, or on all of them | [`wgbind`](https://pkg.go.dev/github.com/djylb/tunx/wgbind) | all |
| to write a driver of your own | [`ifplan`](https://pkg.go.dev/github.com/djylb/tunx/ifplan) | all |
| TCP and UDP without a device or privileges | [`netstack`](netstack/README.md), a module of its own | all |

## Good to know

- Windows needs `wintun.dll` next to the executable or in System32. [`tundrv`](https://pkg.go.dev/github.com/djylb/tunx/tundrv) says how to put it into your program instead.
- Windows 7 keeps only the last TUN device that was opened, whichever program it belongs to. `Detect` says so in `SingleTUN`; share one device with `Switch`.
- macOS chooses the name of the interface. Ask the device for it.
- A route that already exists on the host is an error, not replaced.
- Make the read buffer as large as the MTU. A packet that does not fit is lost and reported as `io.ErrShortBuffer`.
- On macOS and Windows the kill switch also blocks the LAN, except for the `LocalNetworks` of the route policy.

See the [API reference](https://pkg.go.dev/github.com/djylb/tunx) for the rest.

## License

[Apache-2.0](LICENSE)
