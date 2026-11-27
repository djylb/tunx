//go:build linux || darwin || freebsd || openbsd

package tundrv

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
)

var _ tunx.TUNFDOpener = (*Driver)(nil)

// OpenTUNFD takes ownership of fd on success. c.Name is an optional label
// and c.MTU is the declared MTU. The descriptor is put into nonblocking
// mode. The provider configures the interface.
// Set packetInfo for Linux tun_pi or a network-order address family header
// on macOS and BSD. Supply individual IP packets with offload headers disabled.
func (*Driver) OpenTUNFD(fd int, c tunx.TunConfig, packetInfo bool) (tunx.Device, error) {
	if err := validateMTU(c.MTU); err != nil {
		return nil, err
	}
	d, err := adoptFD(fd, c, packetInfo)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// fdDevice has only packet I/O capabilities. Independent buffers allow one
// reader and writer to run concurrently.
type fdDevice struct {
	file       *os.File
	name       string
	mtu        int
	packetInfo bool
	rmu        sync.Mutex
	readBuf    []byte
	wmu        sync.Mutex
	writeBuf   []byte
}

const maxPacket = 65535

func adoptFD(fd int, c tunx.TunConfig, packetInfo bool) (*fdDevice, error) {
	if fd < 0 {
		return nil, unix.EBADF
	}
	// Set nonblocking before NewFile so the runtime poller can wake a
	// blocked device read when Close releases the descriptor.
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	d := &fdDevice{
		file:       os.NewFile(uintptr(fd), c.Name),
		name:       c.Name,
		mtu:        c.MTU,
		packetInfo: packetInfo,
		readBuf:    make([]byte, maxPacket+4),
	}
	if packetInfo {
		d.writeBuf = make([]byte, maxPacket+4)
	}
	return d, nil
}

func (d *fdDevice) Read(b []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	n, err := d.file.Read(d.readBuf)
	if err != nil {
		return 0, err
	}
	packet := d.readBuf[:n]
	if d.packetInfo {
		if n < 5 {
			return 0, io.ErrUnexpectedEOF
		}
		packet = packet[4:]
		proto := packetProtocol(packet[0])
		if proto == 0 || binary.BigEndian.Uint32(d.readBuf[:4]) != proto {
			return 0, errors.New("tunx: invalid packet information header")
		}
	}
	if len(packet) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, packet), nil
}

func packetProtocol(first byte) uint32 {
	switch first >> 4 {
	case 4:
		return packetIPv4
	case 6:
		return packetIPv6
	default:
		return 0
	}
}

func (d *fdDevice) Write(b []byte) (int, error) {
	if len(b) > maxPacket {
		return 0, errors.New("tunx: packet too large")
	}
	if len(b) == 0 {
		return 0, io.ErrShortBuffer
	}
	if !d.packetInfo {
		return d.file.Write(b)
	}
	proto := packetProtocol(b[0])
	if proto == 0 {
		return 0, unix.EAFNOSUPPORT
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	binary.BigEndian.PutUint32(d.writeBuf, proto)
	n := copy(d.writeBuf[4:], b)
	written, err := d.file.Write(d.writeBuf[:4+n])
	if err != nil {
		return 0, err
	}
	if written != 4+n {
		return 0, io.ErrShortWrite
	}
	return n, nil
}

func (d *fdDevice) MTU() int              { return d.mtu }
func (d *fdDevice) Name() string          { return d.name }
func (d *fdDevice) MAC() net.HardwareAddr { return nil }
func (d *fdDevice) Layer() tunx.Layer     { return tunx.L3 }
func (d *fdDevice) Close() error          { return d.file.Close() }
