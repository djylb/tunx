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
`OnTCP` or `OnUDP`. Keep reading the device while handling connections so
outgoing packets can be delivered.

## Dial before answering

Both callbacks run concurrently on their own goroutines. Each request
provides a read-only `Flow` with the peer in `Src` and original destination
in `Dst`, plus `Packet`, an independent copy of the opening IP packet.
You can retain that copy after the callback returns.

```go
cfg.OnTCP = func(r *netstack.TCPRequest) {
    upstream, err := dialer.DialContext(r.Context(), "tcp", r.Flow.Dst.String())
    if err != nil {
        _ = r.Refuse(true)
        return
    }
    defer upstream.Close()
    client, err := r.Accept()
    if err != nil {
        return
    }
    defer client.Close()
    relay(client, upstream)
}
```

Only `Accept` sends a SYN-ACK. It waits for the handshake and returns a
connection supporting `CloseRead()`, `CloseWrite()` and `Abort(error)`. The
caller owns it. Abort resets the peer. CloseRead leaves writes and deadline
updates available. Read and write deadlines both use `Config.Clock`.
`Refuse(true)` resets the attempt. To supply an ICMP response yourself,
call `Refuse(false)` and, if it succeeds, construct the reply from
`r.Packet`. Returning without a decision silently drops the attempt.
Concurrent decisions are safe. Only the first takes effect. Later or
canceled decisions return `netstack.ErrRequestDone`.

A pending request covers one source and destination address and port pair.
Repeated SYNs neither start more dials nor refresh the timeout. Set
`MaxPendingTCP` to bound requests, including handshakes in progress
(default 1024). Excess SYNs are silently dropped and may be retried later.
A peer reset or stack closure cancels a pending request. For peers that
disappear silently, `TCPRequestTimeout` limits the wait for a decision
(default 30 seconds from the first SYN). Expiry drops the request silently.
Zero selects each default. A negative limit allows any number of pending
requests. A negative timeout disables the decision timer. Only a valid
reset at the expected sequence number (SYN sequence plus one) cancels
the dial. After acceptance a silent peer times out independently after
127 seconds of SYN-ACK backoff (1, 2, 4, 8, 16, 32 and 64 seconds).
`Stack.Stats()` reports the current `TCPPending` and cumulative
`TCPPendingDrops` for new SYNs dropped at capacity.

The request context ends on cancellation, expiry, callback return or the
first decision. Use it for the target dial only. Set a shorter dial timeout
to leave time to send a refusal. Closing the stack interrupts handshakes
and cancels pending dials without waiting for callback code to return.

## UDP and read notifications

`OnUDP` receives a `*netstack.UDPRequest`. Its connected `Conn` has the
opening datagram queued. Return true to keep it or false to close it.
Close retained flows on idle expiry.

Dialed, accepted and forwarded connections support
`TryRead(p []byte) (int, error)` and
`NotifyReadable(f func()) (stop func() bool)`. A temporary lack of data
returns an error with `WouldBlock() bool` reporting true. Register once
per notification. The callback can run immediately for data, EOF, closure,
a read error or an expired deadline. It may reenter the connection and
should return promptly. Calling `stop` returns true only when it prevented
the call. Use one reader at a time.
