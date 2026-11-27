// Package testkit provides isolated network namespaces for driver tests.
package testkit

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// InNetns runs f on a thread of its own in a new network namespace; the
// thread ends with f (it is never unlocked). Needs root.
func InNetns(t testing.TB, f func() error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (a private network namespace)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	type result struct {
		err     error
		unshare bool
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			done <- result{err: err, unshare: true}
			return
		}
		done <- result{err: f()}
	}()
	select {
	case r := <-done:
		if r.unshare && errors.Is(r.err, unix.EPERM) {
			t.Skipf("cannot create a private network namespace: %v", r.err)
		}
		if r.err != nil {
			t.Fatal(r.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
