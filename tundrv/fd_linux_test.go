package tundrv

import (
	"errors"

	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
	"github.com/djylb/tunx/internal/testkit"
)

func TestOpenTUNFDInNetns(t *testing.T) {
	for _, mode := range []struct {
		name  string
		flags uint16
	}{{"raw", unix.IFF_TUN | unix.IFF_NO_PI}, {"tun_pi", unix.IFF_TUN}} {
		t.Run(mode.name, func(t *testing.T) {
			testkit.InNetns(t, func() error { return exerciseTUNFD(mode.flags) })
		})
	}
}

func exerciseTUNFD(flags uint16) (err error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var req unix.Ifreq
	req.SetUint16(flags)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, &req); err != nil {
		_ = unix.Close(fd)
		return err
	}
	name := req.Name()
	d, err := new(Driver).OpenTUNFD(fd, tunx.TunConfig{Name: name, MTU: 1300}, tunx.FDOptions{PacketInfo: flags&unix.IFF_NO_PI == 0})
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	defer func() {
		err = errors.Join(err, d.Close())
		if _, e := net.InterfaceByName(name); e == nil {
			err = errors.Join(err, errors.New("device still present after fd close"))
		}
	}()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if ifi.Flags&net.FlagUp != 0 || ifi.MTU == d.MTU() {
		return errors.New("adopting fd changed the link")
	}
	if err = rtnl.LinkUp(ifi.Index); err != nil {
		return err
	}
	cfg := rtnl.IfConfig{Index: ifi.Index}
	if err = cfg.Bind(); err != nil {
		return err
	}
	defer cfg.Close()
	a := netip.MustParsePrefix("192.0.2.1/24")
	if _, err = cfg.Set(1, []netip.Prefix{a}, nil); err != nil {
		return err
	}
	return echoIPv4(d, netip.MustParseAddrPort("192.0.2.2:12345"))
}
