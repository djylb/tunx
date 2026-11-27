//go:build !freebsd && !openbsd

package tundrv

import (
	"errors"
	"io"
	"testing"
)

func TestBatchReadShortBuffer(t *testing.T) {
	d := &dev{bufs: [][]byte{make([]byte, offset+10), make([]byte, offset+1)}, sizes: []int{10, 1}, n: 2}
	if n, err := d.Read(make([]byte, 9)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short read %d, %v", n, err)
	}
	if n, err := d.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("next packet %d, %v", n, err)
	}
}
