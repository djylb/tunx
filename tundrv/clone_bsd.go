//go:build freebsd || openbsd

package tundrv

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

// A created BSD tunnel owns both a clone interface and its packet descriptor.
type dev struct {
	*fdDevice
	plat     platform
	mu       sync.Mutex // serializes configuration with destruction and unit reuse
	closed   bool
	closeErr error
}

func (*Driver) open(c tunx.TunConfig) (tunx.Device, error) {
	name, err := cloneTUN(c.Name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/"+name, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.Join(err, cloneIoctl(name, unix.SIOCIFDESTROY))
	}
	if err = initPacketHeader(fd); err != nil {
		return nil, errors.Join(err, unix.Close(fd), cloneIoctl(name, unix.SIOCIFDESTROY))
	}
	c.Name = name
	packet, err := adoptFD(fd, c, true)
	if err != nil {
		return nil, errors.Join(err, unix.Close(fd), cloneIoctl(name, unix.SIOCIFDESTROY))
	}
	x := &dev{fdDevice: packet}
	if err = x.plat.init(x, c); err == nil {
		err = x.SetMTU(c.MTU)
	}
	if err != nil {
		return nil, errors.Join(err, x.Close())
	}
	return x, nil
}

// Claim the numbered interface before opening its device node. An existing
// but idle clone may still own addresses and routes belonging to another user.
func cloneTUN(name string) (string, error) {
	switch name {
	case "", "tun", "tun%d":
		for unit := 0; ; unit++ {
			name = "tun" + strconv.Itoa(unit)
			err := cloneIoctl(name, unix.SIOCIFCREATE)
			if !errors.Is(err, unix.EEXIST) {
				return name, err
			}
		}
	default:
		unit, err := strconv.ParseUint(strings.TrimPrefix(name, "tun"), 10, 31)
		if err != nil || name != "tun"+strconv.FormatUint(unit, 10) {
			return "", fmt.Errorf("tunx: invalid TUN name %q (use tunN or tun%%d)", name)
		}
		return name, cloneIoctl(name, unix.SIOCIFCREATE)
	}
}

func cloneIoctl(name string, request uint) error {
	fd, err := sock(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var req ifreqFlags
	copy(req.name[:], name)
	return ioctl(fd, request, &req)
}

func (x *dev) Close() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.closed {
		x.closed = true
		name, lookupErr := x.interfaceName()
		closeErr := x.fdDevice.Close()
		if lookupErr == nil {
			lookupErr = cloneIoctl(name, unix.SIOCIFDESTROY)
		}
		x.closeErr = errors.Join(closeErr, lookupErr)
	}
	return x.closeErr
}

// Resolve the unit by the index captured at creation. A stale name can
// refer to a different interface after a rename or external destruction.
func (x *dev) interfaceName() (string, error) {
	if x.plat.index == 0 {
		// Rollback when init failed before obtaining an index for the new clone.
		return x.name, nil
	}
	ifi, err := net.InterfaceByIndex(x.plat.index)
	if err != nil {
		return "", err
	}
	return ifi.Name, nil
}

func (x *dev) Configure(version uint64, addrs []netip.Prefix, routes []tunx.Route) (tunx.Applied, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return tunx.Applied{}, net.ErrClosed
	}
	return x.plat.configure(version, addrs, routes)
}

func (x *dev) MTU() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return 0
	}
	ifi, err := net.InterfaceByIndex(x.plat.index)
	if err != nil {
		return 0
	}
	return ifi.MTU
}

func (x *dev) SetMTU(mtu int) error {
	if err := validateMTU(mtu); err != nil {
		return err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return net.ErrClosed
	}
	name, err := x.interfaceName()
	if err != nil {
		return err
	}
	fd, err := sock(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var req struct {
		name [unix.IFNAMSIZ]byte
		mtu  int32
		_    [12]byte
	}
	copy(req.name[:], name)
	req.mtu = int32(mtu)
	return ioctl(fd, unix.SIOCSIFMTU, &req)
}
