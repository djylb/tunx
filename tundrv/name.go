package tundrv

import (
	"crypto/sha256"
	"strconv"
	"strings"
)

// numbered is pattern with its %d replaced by the smallest number whose
// name is not taken (systems that do not number interface names
// themselves: Windows); a pattern without %d is returned as is.
func numbered(pattern string, taken func(string) bool) string {
	if !strings.Contains(pattern, "%d") {
		return pattern
	}
	for i := 0; ; i++ {
		n := strings.Replace(pattern, "%d", strconv.Itoa(i), 1)
		if !taken(n) {
			return n
		}
	}
}

// stableGUID is a version-5-style GUID derived from the interface name
// (RFC 4122 layout, Windows byte order is the caller's): the same name
// gets the same adapter GUID on every start, so Windows keeps one network
// profile per interface instead of adding one per run.
func stableGUID(namespace, name string) (d1 uint32, d2, d3 uint16, d4 [8]byte) {
	h := sha256.Sum256([]byte(namespace + "\x00" + name))
	d1 = uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	d2 = uint16(h[4])<<8 | uint16(h[5])
	d3 = (uint16(h[6])<<8|uint16(h[7]))&0x0fff | 0x5000
	copy(d4[:], h[8:16])
	d4[0] = d4[0]&0x3f | 0x80
	return
}
