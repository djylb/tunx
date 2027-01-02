package routedrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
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
	if block {
		tag := "tag tunx_21700"
		for _, word := range []string{"icmp6-type", "67:68", "546:547"} {
			found := false
			for line := range strings.SplitSeq(rules, "\n") {
				if strings.HasPrefix(line, "pass out") && strings.Contains(line, word) && strings.Contains(line, tag) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing tagged %s rule in %s", word, rules)
			}
		}
	}
	if blocks == 0 {
		t.Fatal("no PF block rules")
	}
}
func guardRemoval(t *testing.T, g tunx.Guard) func() {
	t.Helper()
	token := g.(*nativeGuard).p.log.Firewall.Token
	return func() {
		if got, err := hasPFToken(token); got || err != nil {
			t.Error("stale PF reference", got, err)
		}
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

func damageGuard(t *testing.T, g tunx.Guard) {
	t.Helper()
	ng := g.(*nativeGuard)
	checkDrift := func() {
		t.Helper()
		if ok, err := ng.p.firewall.intact(ng.p); err != nil || ok {
			t.Fatal("PF drift not detected", ok, err)
		}
		if err := ng.SetBlock(ng.block); err != nil {
			t.Fatal(err)
		}
		if ok, err := ng.p.firewall.intact(ng.p); err != nil || !ok {
			root, _ := pf("-s", "rules")
			actual, _ := anchorRules(ng.p.cfg)
			t.Fatalf("PF repair incomplete %v %v\nroot:\n%s\nanchor:\n%s\nwant:\n%s", ok, err, root, actual, ng.p.firewall.readback)
		}
	}
	if _, err := runPF(nil, "pass out all no state\n", "-a", anchor(ng.p.cfg), "-R", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	checkDrift()
	// Simulate a system filter reload that omits the hook. Preserve the
	// rest of the disposable VM's root filter rules.
	root, err := pf("-s", "rules")
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for line := range strings.SplitSeq(root, "\n") {
		if !hasFilterHook(line) {
			rules = append(rules, line)
		}
	}
	if _, err = runPF(nil, strings.Join(rules, "\n"), "-R", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	checkDrift()
	if _, err = pf("-d"); err != nil {
		t.Fatal(err)
	}
}
func verifyPeers(t *testing.T, g tunx.Guard, peers []netip.AddrPort) {
	t.Helper()
	rules, err := anchorRules(g.(*nativeGuard).p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	peerRules := 0
	for line := range strings.SplitSeq(rules, "\n") {
		if strings.Contains(line, " user ") {
			peerRules++
		}
	}
	if peerRules != 2*len(peers) {
		t.Fatal("unexpected peer rules", rules)
	}
	for _, peer := range peers {
		if !strings.Contains(rules, peer.Addr().String()) {
			t.Fatal("missing PF peer", peer, rules)
		}
	}
}

func TestPFStateSelection(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.9")
	peer := netip.AddrPortFrom(addr, 443)
	p := &policy{links: map[uint64]*nativeRouter{1: {name: "utun9"}}}
	for _, tc := range []struct {
		iface            string
		port             uint16
		direction, proto byte
		block, want      bool
	}{
		{"en0", 53, 1, unix.IPPROTO_TCP, true, false},
		{"en0", 443, 2, unix.IPPROTO_TCP, true, false},
		{"en0", 444, 2, unix.IPPROTO_TCP, true, true},
		{"en0", 53, 2, unix.IPPROTO_UDP, true, true},
		{"en0", 153, 2, unix.IPPROTO_TCP, false, false},
		{"utun9", 53, 2, unix.IPPROTO_TCP, true, false},
	} {
		var state [pfStateSize]byte
		state[282], state[284], state[285] = unix.AF_INET, tc.proto, tc.direction
		copy(state[8:24], tc.iface)
		copy(state[72:], addr.AsSlice())
		binary.BigEndian.PutUint16(state[88:], tc.port)
		kill, ok := stateKill(p, []netip.AddrPort{peer}, tc.block, state[:])
		if ok != tc.want || ok && (binary.BigEndian.Uint16(kill.dst.xport[:]) != tc.port || kill.dst.op != 2) {
			t.Fatal(tc, ok)
		}
	}
}

func statefulUplink(t *testing.T, name string, dst netip.Addr) func(bool) {
	t.Helper()
	const path = "tunx/z_ci_states"
	rule := fmt.Sprintf("pass out quick on %s inet proto udp from any to %s keep state (if-bound)\n", name, dst)
	if _, err := runPF(nil, rule, "-a", path, "-R", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, e := pf("-a", path, "-F", "rules"); e != nil {
			t.Error(e)
		}
	})
	return func(block bool) {
		fd, e := unix.Open("/dev/pf", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = unix.Close(fd) }()
		states, e := pfEntries(fd, 25, pfStateSize)
		if e != nil {
			t.Fatal(e)
		}
		seen := make(map[uint16]bool)
		for i := 0; i < len(states); i += pfStateSize {
			state := states[i : i+pfStateSize]
			if state[282] == unix.AF_INET && state[284] == unix.IPPROTO_UDP && state[285] == 2 && netip.AddrFrom4([4]byte(state[72:76])) == dst {
				seen[binary.BigEndian.Uint16(state[88:90])] = true
			}
		}
		if !seen[40501] || seen[40502] == block {
			t.Fatalf("block=%t, PF states to %s: %v", block, dst, seen)
		}
	}
}

func saveCrashGuard(t *testing.T, g tunx.Guard) {
	t.Helper()
	token := g.(*nativeGuard).p.log.Firewall.Token
	// Exercise the crash window after pfctl printed its token and before
	// the owner checkpointed that token in JSON.
	p := g.(*nativeGuard).p
	p.log.Firewall.Token = 0
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("TUNX_CRASH_WITNESS"), []byte(strconv.FormatUint(token, 10)), 0600); err != nil {
		t.Fatal(err)
	}
}
func readCrashGuard(t *testing.T, path string) func() {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	token, err := strconv.ParseUint(string(data), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	held, err := hasPFToken(token)
	if !held || err != nil {
		t.Fatal("crash released PF token", held, err)
	}
	verifyGuard(t, nil, true)
	return func() {
		if held, e := hasPFToken(token); held || e != nil {
			t.Fatal("recovery left token", held, e)
		}
		rules, e := anchorRules(ciPolicy())
		if e != nil || strings.TrimSpace(rules) != "" {
			t.Fatal("recovery left anchor", rules, e)
		}
	}
}

func TestPFControlPlaneTags(t *testing.T) {
	p := &policy{cfg: ciPolicy()}
	for _, block := range []bool{false, true} {
		rules, err := pfRules(p, nil, block)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range []string{"inet6 proto 58 all icmp6-type { 133 134 135 136 }", "inet proto udp from any port 67:68 to any port 67:68", "inet6 proto udp from any port 546:547 to any port 546:547"} {
			if strings.Contains(rules, "pass out "+spec+" no state tag tunx_21700\n") != block {
				t.Fatalf("block=%t: %s", block, rules)
			}
		}
	}
}

// pfctl reports an optimizer failure for filter-only loads but exits zero
// with the anchor flushed. Both guard modes must read back as loaded.
func TestPFAnchorReadback(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	p := &policy{cfg: tunx.RouteConfig{PriorityBase: 99}}
	t.Cleanup(func() { _, _ = pf("-a", anchor(p.cfg), "-F", "rules") })
	for _, block := range []bool{false, true} {
		rules, err := pfRules(p, []netip.AddrPort{netip.MustParseAddrPort("198.18.0.1:9")}, block)
		if err != nil {
			t.Fatal(err)
		}
		if err = loadAnchor(p, rules); err != nil {
			t.Fatal(err)
		}
		back, err := anchorRules(p.cfg)
		if err != nil || !strings.Contains(back, "block drop out quick") || !strings.Contains(back, "198.18.0.1") {
			t.Fatalf("block %v readback %q %v", block, back, err)
		}
	}
}

func TestFollowTableJoinsChanges(t *testing.T) {
	const events = 500
	read, checks := 0, 0
	all, last := make(chan struct{}), errors.New("closed")
	began, checked := make(chan struct{}), make(chan struct{})
	err := followTable(func(b []byte) (int, error) {
		if read++; read == 2 {
			<-began
		}
		switch {
		case read <= events:
			b[3] = unix.RTM_ADD
			return 4, nil
		case read == events+1:
			b[3] = unix.RTM_MISS
			close(all)
			return 4, nil
		}
		<-checked // what came during the first check had one of its own
		return 0, last
	}, func() bool {
		if checks++; checks == 1 {
			close(began)
			<-all
		} else {
			close(checked)
		}
		return true
	})
	if !errors.Is(err, last) || checks != 2 {
		t.Fatal(checks, err)
	}
	if err = followTable(func(b []byte) (int, error) { b[3] = unix.RTM_ADD; return 4, nil }, func() bool { return false }); err != nil {
		t.Fatal(err)
	}
}

// The local networks pass the block, but a resolver there does not.
func TestPFLocalNetworks(t *testing.T) {
	p := &policy{cfg: ciPolicy()}
	without, err := pfRules(p, nil, true)
	if err != nil || strings.Contains(without, "port = 53") {
		t.Fatal(without, err)
	}
	p.live.LocalNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("fe80::/10")}
	rules, err := pfRules(p, nil, true)
	if err != nil || !strings.HasSuffix(rules, `block drop out quick proto { tcp udp } from any to any port = 53 ! tagged tunx_21700
pass out inet from any to 192.0.2.0/24 no state tag tunx_21700
pass out inet6 from any to fe80::/10 no state tag tunx_21700
block drop out quick all ! tagged tunx_21700
`) {
		t.Fatal(rules, err)
	}
	if rules, err = pfRules(p, nil, false); err != nil || strings.Contains(rules, "192.0.2.0/24") {
		t.Fatal(rules, err)
	}
}
