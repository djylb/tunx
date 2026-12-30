package routepolicy

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
)

// Device binds routers to one open interface. A numeric link ID can be
// reused, so a new open never inherits the previous device's readers.
type Device struct {
	link    uint64
	readers map[*State]func() []netip.Prefix
}

var devices = struct {
	sync.Mutex
	byLink map[uint64]*Device
}{byLink: make(map[uint64]*Device)}

// Open registers this device for routers opened on link from now on.
func (d *Device) Open(link uint64) {
	devices.Lock()
	defer devices.Unlock()
	d.link = link
	d.readers = make(map[*State]func() []netip.Prefix)
	devices.byLink[link] = d
}

// Close retires this device without disturbing a replacement on the same link.
func (d *Device) Close() {
	devices.Lock()
	defer devices.Unlock()
	if devices.byLink[d.link] == d {
		delete(devices.byLink, d.link)
	}
}

// Attach registers the policy's router on the device open at router creation.
// Routers can also operate on interfaces opened outside the driver.
func (s *State) Attach(link uint64, read func() []netip.Prefix) func() {
	devices.Lock()
	defer devices.Unlock()
	d := devices.byLink[link]
	if d == nil {
		return func() {}
	}
	d.readers[s] = read
	return func() {
		devices.Lock()
		defer devices.Unlock()
		delete(d.readers, s)
	}
}

// Merge calls readers outside the registry lock: each takes its own
// policy lock, which is also held when attaching or detaching a router.
func (d *Device) Merge(routes []netip.Prefix) []netip.Prefix {
	devices.Lock()
	if devices.byLink[d.link] != d || len(d.readers) == 0 {
		devices.Unlock()
		return routes
	}
	readers := slices.Collect(maps.Values(d.readers))
	devices.Unlock()

	merged := routes
	for _, read := range readers {
		merged = append(merged, read()...)
	}
	devices.Lock()
	current := devices.byLink[d.link] == d
	devices.Unlock()
	if !current || len(merged) == len(routes) {
		return routes
	}
	slices.SortFunc(merged, netip.Prefix.Compare)
	return slices.Compact(merged)
}
