package linkbinding_test

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/linkbinding"
)

// This interface stands in for a platform driver. Its generation is the one
// read back from the installed address and route plan.
type memoryInterface struct{ address netip.Prefix }

func (d *memoryInterface) Configure(v uint64, addresses []netip.Prefix, _ []tunx.Route) (tunx.Applied, error) {
	d.address = netip.Prefix{}
	if len(addresses) > 0 {
		d.address = addresses[0]
	}
	return tunx.Applied{V4: v, V6: v}, nil
}

// pipe carries encoded control messages, as a transport would.
func pipe(ch chan<- []byte) linkbinding.Signal {
	return func(ctx context.Context, m linkbinding.Message) error {
		b, err := m.MarshalBinary()
		if err != nil {
			return err
		}
		select {
		case ch <- b:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func Example() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, back := make(chan []byte, 1), make(chan []byte, 1)
	source := func(context.Context) (linkbinding.Snapshot, error) {
		return linkbinding.Snapshot{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24")}}, nil
	}
	p, err := (linkbinding.Provider{}).Serve(ctx, pipe(out), source)
	if err != nil {
		panic(err)
	}
	defer func() { _ = p.Close() }()
	dev := new(memoryInterface)
	c, err := (linkbinding.Client{}).Attach(ctx, pipe(back), linkbinding.IPDevice(dev))
	if err != nil {
		panic(err)
	}
	defer func() { _ = c.Close() }()
	deliver := func(b *linkbinding.Binding, data []byte) {
		var m linkbinding.Message
		if e := m.UnmarshalBinary(data); e != nil {
			panic(e)
		}
		if _, e := b.Receive(m); e != nil {
			panic(e)
		}
	}
	deliver(c, <-out) // Install, read back, acknowledge.
	fmt.Println(dev.address, c.Path(linkbinding.IPv4).Address.IsValid())
	deliver(p, <-back)
	deliver(c, <-out) // Echo of the acknowledgement.
	fmt.Println(c.Path(linkbinding.IPv4).Address, c.Preferred(linkbinding.IPv4))
	// Output:
	// 192.0.2.7/32 false
	// 192.0.2.7/24 true
}

func ExampleCompose() {
	static := linkbinding.Snapshot{Addresses: []netip.Prefix{netip.MustParsePrefix("fd00::7/64")}}
	lease := linkbinding.Snapshot{
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24")},
		Server:    netip.MustParseAddr("192.0.2.1"),
	}
	s, err := linkbinding.Compose(static, lease)
	if err != nil {
		panic(err)
	}
	fmt.Println(s.Addresses, s.Server)
	// Output:
	// [fd00::7/64 192.0.2.7/24] 192.0.2.1
}
