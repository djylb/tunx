package pkt

import (
	"encoding/binary"
	"testing"
)

// The option may start at any byte, and a peer discards a segment whose checksum is wrong.
func TestClampMSSKeepsTheChecksum(t *testing.T) {
	for pad := range 4 {
		b := make([]byte, 20+20+8)
		b[0], b[8], b[9] = 0x45, 64, ProtoTCP
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		copy(b[12:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
		tcp := b[20:]
		tcp[12], tcp[13] = 7<<4, 2
		for i := range 8 {
			tcp[20+i] = 1
		}
		copy(tcp[20+pad:], []byte{2, 4, 0x05, 0xb4})
		sum := func() uint16 { return Checksum(tcp, 0x0a00+1+0x0a00+2+ProtoTCP+uint32(len(tcp))) }
		binary.BigEndian.PutUint16(tcp[16:], sum())
		if !ClampMSSIP(b, 1280) {
			t.Fatalf("offset %d: not lowered", pad)
		}
		if mss := binary.BigEndian.Uint16(tcp[22+pad:]); mss != 1240 {
			t.Errorf("offset %d: MSS %d", pad, mss)
		}
		if got := sum(); got != 0 {
			t.Errorf("offset %d: checksum off by %#x", pad, got)
		}
	}
}
