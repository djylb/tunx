//go:build linux || darwin || windows || freebsd || openbsd

package tundrv

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/tunx"
)

func echoIPv4(d tunx.Device, peer netip.AddrPort) error {
	batch, ok := d.(tunx.BatchDevice)
	if !ok || batch.BatchSize() != 1 || batch.Offload() != (tunx.Offload{}) {
		return errors.New("expected an unaccelerated device with batch size one")
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	payload := []byte("packet from the private namespace")
	if _, err = conn.Write(payload); err != nil {
		return err
	}
	const head = tunx.Headroom
	var data [head + 1600]byte
	buf := data[head:]
	bufs := [][]byte{data[:]}
	var sizes [1]int
	var n int
	for {
		_, err = batch.ReadBatch(bufs, sizes[:], head)
		n = sizes[0]
		if err != nil {
			return err
		}
		// A newly configured interface also carries traffic the system
		// originates, such as IPv6 discovery and IGMP reports; wait for
		// the datagram sent to peer.
		if n == 0 || isUDPv4To(buf[:n], peer.Addr()) {
			break
		}
	}
	const headerLen, udpProtocol = 28, 17 // IPv4 and UDP
	if n != headerLen+len(payload) || buf[0] != 0x45 || buf[9] != udpProtocol || !bytes.Equal(buf[headerLen:n], payload) {
		return fmt.Errorf("unexpected IPv4 packet %x", buf[:n])
	}
	// Reflect the datagram. Swapping addresses preserves the IPv4 checksum.
	src, dst := [4]byte(buf[12:16]), [4]byte(buf[16:20])
	copy(buf[12:16], dst[:])
	copy(buf[16:20], src[:])
	buf[20], buf[21], buf[22], buf[23] = buf[22], buf[23], buf[20], buf[21]
	buf[26], buf[27] = 0, 0
	bufs[0] = data[:head+n]
	if nw, err := batch.WriteBatch(bufs, head); err != nil || nw != 1 {
		return fmt.Errorf("batch echo write = %d, %w", nw, err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		return err
	}
	if !bytes.Equal(buf[:n], payload) {
		return fmt.Errorf("reflected payload %x", buf[:n])
	}
	return nil
}

// isUDPv4To reports whether p is an IPv4 UDP packet addressed to dst.
func isUDPv4To(p []byte, dst netip.Addr) bool {
	const udpProtocol = 17
	return len(p) >= 20 && p[0]>>4 == 4 && p[9] == udpProtocol && netip.AddrFrom4([4]byte(p[16:20])) == dst
}
