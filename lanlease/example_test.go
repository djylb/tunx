package lanlease_test

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/tunx/lanlease"
	"github.com/djylb/tunx/pkt"
)

type frames struct{ n int }

func (f *frames) Write(b []byte) (int, error) { f.n++; return len(b), nil }

func Example() {
	now := time.Unix(100, 0)
	mac := pkt.MAC{2, 0, 0, 0, 0, 1}
	port := new(frames)
	m, err := lanlease.New(now, lanlease.Config{
		Port: port, MAC: mac, Probes: lanlease.ProbeConfig{Count: 1},
		OnChange: func(l lanlease.Leases) error {
			fmt.Println("leases:", l.DHCP.Addr, l.SLAAC.Address)
			return nil
		},
	})
	if err != nil {
		panic(err)
	}
	defer m.Close()

	// Select an address from a verified router advertisement.
	ra := pkt.RouterAdvertisement{
		Router:   netip.MustParseAddr("fe80::1"),
		Lifetime: 30 * time.Minute,
		Prefixes: []pkt.PrefixInformation{{
			Prefix: netip.MustParsePrefix("2001:db8::/64"), OnLink: true, Autonomous: true,
			Preferred: time.Hour, Valid: 2 * time.Hour,
		}},
	}
	if err = m.SetSLAAC(now, m.SLAAC().Update(ra, now, lanlease.SelectOptions{MAC: mac})); err != nil {
		panic(err)
	}
	lease := &lanlease.Lease{
		Addr:     netip.MustParsePrefix("192.0.2.7/24"),
		Server:   netip.MustParseAddr("192.0.2.1"),
		Acquired: now, Time: time.Hour,
	}
	if err = m.DHCP(now, lease); err != nil {
		panic(err)
	}
	// The pending candidates are probed together and published after the
	// quiet interval.
	now = m.Deadline()
	if err = m.Advance(now); err != nil {
		panic(err)
	}
	fmt.Println("probe frames:", port.n)
	// Output:
	// leases: 192.0.2.7/24 2001:db8::ff:fe00:1/64
	// probe frames: 3
}
