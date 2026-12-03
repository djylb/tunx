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
// Set o.PacketInfo for Linux tun_pi or a network-order address family header
// on macOS and BSD. Supply individual IP packets with offload headers disabled.
func (*Driver) OpenTUNFD(fd int, c tunx.TunConfig, o tunx.FDOptions) (tunx.Device, error) {
	if err := validateMTU(c.MTU); err != nil {
		return nil, err
	}
	d, err := adoptFD(fd, c, o.PacketInfo)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// fdDevice has only packet I/O capabilities. Independent buffers allow one
// reader and writer to run concurrently.
type fdDevice struct {
	file              *os.File
	name              string
	readBuf, writeBuf []byte
	mtu               int
	rmu, wmu          sync.Mutex
	packetInfo        bool
}

var _ tunx.BatchDevice = (*fdDevice)(nil)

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
		// Leave one extra byte to detect packets larger than the supported
		// payload even when the descriptor truncates a read.
		readBuf: make([]byte, maxPacket+4+1),
	}
	if packetInfo {
		d.writeBuf = make([]byte, maxPacket+4)
	}
	return d, nil
}

func (*fdDevice) BatchSize() int        { return 1 }
func (*fdDevice) Offload() tunx.Offload { return tunx.Offload{} }

func (d *fdDevice) Read(b []byte) (int, error) {
	var sizes [1]int
	_, err := d.ReadBatch([][]byte{b}, sizes[:], 0)
	return sizes[0], err
}

func (d *fdDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	if err := packetReadArgs(bufs, sizes, offset); err != nil || len(bufs) == 0 {
		return 0, err
	}
	b := bufs[0][offset:]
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
	if len(packet) > maxPacket || len(packet) > len(b) {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(b, packet)
	return 1, nil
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
	if _, err := d.WriteBatch([][]byte{b}, 0); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (d *fdDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if err := packetWriteArgs(bufs, offset); err != nil {
		return 0, err
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	for i, b := range bufs {
		if err := d.writePacket(b, offset); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (d *fdDevice) writePacket(b []byte, offset int) error {
	if !d.packetInfo {
		_, err := d.file.Write(b[offset:])
		return err
	}
	proto := packetProtocol(b[offset])
	if proto == 0 {
		return unix.EAFNOSUPPORT
	}
	if offset >= 4 {
		b = b[offset-4:]
	} else {
		n := copy(d.writeBuf[4:], b[offset:])
		b = d.writeBuf[:4+n]
	}
	binary.BigEndian.PutUint32(b, proto)
	if _, err := d.file.Write(b); err != nil {
		return err
	}
	return nil
}

func (d *fdDevice) MTU() int              { return d.mtu }
func (d *fdDevice) Name() string          { return d.name }
func (d *fdDevice) MAC() net.HardwareAddr { return nil }
func (d *fdDevice) Layer() tunx.Layer     { return tunx.L3 }
func (d *fdDevice) Close() error          { return d.file.Close() }
