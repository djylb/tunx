package routedrv

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func addressNotifications(t *testing.T) func() {
	t.Helper()
	fd, err := routeSocket()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		t.Fatal(err)
	}
	return func() {
		var buf [4096]byte
		if _, e := unix.Read(fd, buf[:]); e != nil {
			t.Fatal(e)
		}
	}
}

func verifyGuard(t *testing.T, _ any, block bool) {
	t.Helper()
	rules, err := anchorRules(ciPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var blocks int
	for line := range strings.SplitSeq(rules, "\n") {
		if !strings.HasPrefix(line, "block ") {
			continue
		}
		blocks++
		if !strings.Contains(line, "out quick") || strings.Contains(line, " port ") == block {
			t.Fatalf("unexpected rule: %s", line)
		}
	}
	if blocks == 0 {
		t.Fatal("no PF block rules")
	}
}
func guardRemoval(t *testing.T, _ any) func() {
	t.Helper()
	return func() {
		rules, e := anchorRules(ciPolicy())
		if e != nil || strings.TrimSpace(rules) != "" {
			t.Fatal(rules, e)
		}
	}
}

func boundIndex(fd uintptr, v4 bool) (int, error) {
	if v4 {
		return unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	}
	return unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF)
}

func TestPFFilterHook(t *testing.T) {
	const hook = `anchor "tunx/*" all`
	if !hasFilterHook("scrub-anchor \"com.apple/*\" all fragment reassemble\n" + hook + "\nblock all") {
		t.Fatal("normalization hid filter hook")
	}
	if hasFilterHook("pass out quick all\n"+hook) || hasFilterHook(hook+" on lo0") {
		t.Fatal("accepted conditional or unreachable hook")
	}
}

func checkHostSettings(t *testing.T, link uint64) func(bool) {
	t.Helper()
	return func(active bool) {
		for _, v4 := range []bool{true, false} {
			rows, err := readTable(v4, ciPolicy().Table)
			if err != nil {
				t.Fatal(err)
			}
			for row, obs := range rows {
				if row.Scoped && obs.marked && !active {
					t.Fatal("stale scoped route", row)
				}
				if !active || row.Scoped || row.Link == link || row.Dst.Bits() != 0 {
					continue
				}
				found := false
				for scoped := range rows {
					if scoped.Link == row.Link && scoped.Dst == row.Dst && scoped.Scoped {
						found = true
						break
					}
				}
				if !found {
					t.Fatal("uplink has no scoped default", row)
				}
			}
		}
	}
}
