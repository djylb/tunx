package tundrv

import (
	"errors"
	"fmt"
	"io"
)

const maxPacket = 65535

func packetReadArgs(bufs [][]byte, sizes []int, offset int) error {
	if offset < 0 || len(sizes) < len(bufs) {
		return fmt.Errorf("tunx: invalid batch read: %w", io.ErrShortBuffer)
	}
	for _, buf := range bufs {
		if len(buf) <= offset {
			return fmt.Errorf("tunx: invalid batch read buffer: %w", io.ErrShortBuffer)
		}
	}
	return nil
}

func packetWriteArgs(bufs [][]byte, offset int) error {
	for _, buf := range bufs {
		if offset < 0 || len(buf) <= offset {
			return fmt.Errorf("tunx: empty packet or invalid offset: %w", io.ErrShortBuffer)
		}
		if len(buf)-offset > maxPacket {
			return errors.New("tunx: packet too large")
		}
	}
	return nil
}
