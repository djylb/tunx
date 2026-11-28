//go:build linux || darwin || windows

package routedrv

import "syscall"

// socketOption runs set on the descriptor of conn on the platforms that
// bind transport sockets to an interface.
func socketOption(conn syscall.RawConn, set func(uintptr) error) error {
	var sockErr error
	if err := conn.Control(func(fd uintptr) { sockErr = set(fd) }); err != nil {
		return err
	}
	return sockErr
}
