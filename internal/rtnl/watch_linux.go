//go:build linux

package rtnl

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// settle is how long a watch waits after the last relevant event before
// it checks: a flush of a table or a script removing several entries is
// checked once, after it is done.
const settle = 100 * time.Millisecond

// rtnlgrpIPv6Rule is RTNLGRP_IPV6_RULE (no RTMGRP_ mask in x/sys).
const rtnlgrpIPv6Rule = 19

// watchGroups are the rtnetlink groups of a watch: routes and rules of
// both families.
const watchGroups = unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | unix.RTMGRP_IPV4_RULE | 1<<(rtnlgrpIPv6Rule-1)

// kept is what a watch keeps installed: the Router's policy, the Guard's
// rules. It is the one framework for both: each says which
// removals concern it and how it checks.
type kept interface {
	// changed reports whether an added/replaced route, a removed route,
	// or a removed rule concerns this policy.
	changed(typ uint16, b []byte) bool
	// check reads back and installs again what is missing.
	check()
}

// watch is a subscription to the route and rule events of the namespace
// it was opened in.
type watch struct {
	f        *os.File
	once     sync.Once
	closeErr error
}

// openWatch subscribes in the calling thread's network namespace.
func openWatch() (*watch, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: watchGroups}); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &watch{f: os.NewFile(uintptr(fd), "rtnetlink")}, nil
}

// close ends a run and releases the socket.
func (w *watch) close() error { w.once.Do(func() { w.closeErr = w.f.Close() }); return w.closeErr }

// run checks k settle after each removal that concerns it (and after an
// overrun of the socket: events were lost) until ctx ends or the watch
// is closed.
func (w *watch) run(ctx context.Context, k kept) {
	ev := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.read(k, ev)
	}()
	stop := context.AfterFunc(ctx, func() { _ = w.f.SetReadDeadline(time.Now()) })
	defer func() {
		stop()
		_ = w.f.SetReadDeadline(time.Now())
		<-done
	}()
	t := time.NewTimer(settle)
	t.Stop()
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-ev:
			t.Reset(settle)
		case <-t.C:
			k.check()
		}
	}
}

// read signals ev on each event that concerns k until the socket fails
// (closed, deadline).
func (w *watch) read(k kept, ev chan<- struct{}) {
	rc, err := w.f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 1<<16)
	for {
		var n int
		var rerr error
		if err := rc.Read(func(fd uintptr) bool {
			n, _, rerr = unix.Recvfrom(int(fd), buf, 0)
			return !errors.Is(rerr, unix.EAGAIN)
		}); err != nil {
			return
		}
		hit := false
		switch {
		case errors.Is(rerr, unix.ENOBUFS):
			hit = true // events were lost
		case rerr != nil:
			return
		default:
			msgs, err := syscall.ParseNetlinkMessage(buf[:n])
			if err != nil {
				hit = true
			}
			for _, m := range msgs {
				if (m.Header.Type == unix.RTM_NEWROUTE || m.Header.Type == unix.RTM_DELROUTE || m.Header.Type == unix.RTM_DELRULE) && k.changed(m.Header.Type, m.Data) {
					hit = true
				}
			}
		}
		if hit {
			select {
			case ev <- struct{}{}:
			default:
			}
		}
	}
}

// rulePrio is the priority of a rule message body (struct fib_rule_hdr
// and attributes); false without one.
func rulePrio(b []byte) (uint32, bool) {
	if len(b) < sizeofRuleHdr {
		return 0, false
	}
	for a := b[sizeofRuleHdr:]; len(a) >= 4; {
		l := int(ne.Uint16(a[0:2]))
		if l < 4 || l > len(a) {
			break
		}
		if ne.Uint16(a[2:4]) == unix.FRA_PRIORITY && l >= 8 {
			return ne.Uint32(a[4:8]), true
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	return 0, false
}
