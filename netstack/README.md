# Userspace IP stack

Import `github.com/djylb/tunx/netstack` to open a packet device without a
host interface. Pass the local prefixes in `netstack.Config.Addrs`, inject
inbound IP packets with `Write`, and forward packets returned by `Read`.
Close the stack when finished to release transports and wake a blocked read.

```go
s, err := netstack.New(netstack.Config{
    Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")},
})
if err != nil {
    return err
}
defer s.Close()

listener, err := s.ListenTCP(netip.MustParseAddrPort("192.0.2.1:8080"))
if err != nil {
    return err
}
defer listener.Close()
```

Call `ListenUDP` for datagrams or `DialContext` with a numeric IP and
port for an outbound transport. To terminate selected incoming flows to
any destination, inject only those flows' packets into the stack and set
`OnTCP` or `OnUDP`. Each callback receives the peer and destination
addresses and a connection bound to them; TCP callbacks run after the
handshake, UDP callbacks with the first datagram queued. Return true to
take ownership of the connection, or false to reset the TCP connection or
close the UDP flow. The stack does not expire UDP flows: close the
connection when the flow goes idle. Keep reading the device while handling
connections so outgoing packets can be delivered.
