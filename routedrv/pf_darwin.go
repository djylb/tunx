package routedrv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/djylb/tunx"
)

type firewall struct{ rules, readback string }
type firewallJournal struct {
	Token uint64 `json:"token"`
}

func pf(args ...string) (string, error) {
	return runPF(nil, "", args...)
}

func runPF(lock *os.File, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/pfctl", args...) //nolint:gosec // G204: fixed executable and switches, with a numeric policy ID for the anchor.
	if lock != nil {
		// If the owner dies with pfctl in flight, the child keeps the claim
		// until its kernel transaction finishes.
		cmd.ExtraFiles = []*os.File{lock}
	}
	cmd.Stdin = strings.NewReader(input)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("pfctl %v: %w: %s", args, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func anchor(c tunx.RouteConfig) string {
	return "tunx/" + strconv.FormatUint(uint64(c.PriorityBase), 10)
}

func anchorRules(c tunx.RouteConfig) (string, error) {
	names, err := pf("-v", "-s", "Anchors")
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Fields(names), anchor(c)) {
		return "", nil
	}
	return pf("-a", anchor(c), "-s", "rules")
}

func flushAnchor(p *policy) (int, error) {
	rules, err := anchorRules(p.cfg)
	if err != nil {
		return 0, err
	}
	count := 0
	if strings.TrimSpace(rules) != "" {
		if _, err = runPF(p.store.lock, "", "-a", anchor(p.cfg), "-F", "rules"); err != nil {
			return 0, err
		}
		count = len(strings.Split(strings.TrimSpace(rules), "\n"))
	}
	// pfctl writes its receipt directly to the locked file. It survives a
	// process exit between kernel enablement and the next JSON journal write.
	token, err := tokenReceipt(p.store.lock)
	if err != nil {
		return count, err
	}
	if token == 0 {
		token = p.log.Firewall.Token
	}
	held, err := hasPFToken(token)
	if err != nil {
		return count, err
	}
	if held {
		if _, err = runPF(p.store.lock, "", "-X", strconv.FormatUint(token, 10)); err != nil {
			return count, err
		}
	}
	p.log.Firewall.Token = 0
	if err = p.store.lock.Truncate(0); err != nil {
		return count, err
	}
	return count, dropIdleHook()
}

// dropIdleHook removes the root hook once no tunx policy anchor holds rules.
func dropIdleHook() error {
	names, err := pf("-v", "-s", "Anchors")
	if err != nil {
		return err
	}
	for name := range strings.FieldsSeq(names) {
		if !strings.HasPrefix(name, "tunx/") {
			continue
		}
		rules, e := pf("-a", name, "-s", "rules")
		if e != nil || strings.TrimSpace(rules) != "" {
			return e
		}
	}
	return removeFilterHook()
}

// The first root filter hook dispatches to tunx policies. A non-quick
// tagging rule leaves the rest of the host ruleset in force for exceptions.
func pfRules(p *policy, peers []netip.AddrPort, block bool) (string, error) {
	tag := "tunx_" + strconv.FormatUint(uint64(p.cfg.PriorityBase), 10)
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "pass out on lo0 all no state tag %s\n", tag)
	for _, id := range sortedLinks(p) {
		name := p.links[id].name
		// Only identifiers suitable for the PF grammar may enter a rule.
		for _, ch := range name {
			valid := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_'
			if !valid {
				return "", errors.New("tunx: invalid PF interface name")
			}
		}
		_, _ = fmt.Fprintf(&b, "pass out on %s all no state tag %s\n", name, tag)
	}
	for _, peer := range peers {
		_, _ = fmt.Fprintf(&b, "pass out proto { tcp udp } from any to %s port = %d user = %d no state tag %s\n", peer.Addr(), peer.Port(), os.Geteuid(), tag)
	}
	if block {
		_, _ = fmt.Fprintf(&b, "pass out inet6 proto 58 all icmp6-type { 133 134 135 136 } no state tag %s\n", tag)
		_, _ = fmt.Fprintf(&b, "pass out inet proto udp from any port 67:68 to any port 67:68 no state tag %s\n", tag)
		_, _ = fmt.Fprintf(&b, "pass out inet6 proto udp from any port 546:547 to any port 546:547 no state tag %s\n", tag)
		_, _ = fmt.Fprintf(&b, "block drop out quick all ! tagged %s\n", tag)
	} else {
		_, _ = fmt.Fprintf(&b, "block drop out quick proto { tcp udp } from any to any port = 53 ! tagged %s\n", tag)
	}
	return b.String(), nil
}

func hasFilterHook(rules string) bool {
	for line := range strings.SplitSeq(rules, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "scrub ") || strings.HasPrefix(line, "no scrub ") || strings.HasPrefix(line, "scrub-anchor ") {
			continue
		}
		return line == `anchor "tunx/*" all` || line == `anchor "tunx/*"`
	}
	return false
}

func (f *firewall) intact(p *policy) (bool, error) {
	status, err := pf("-s", "info")
	if err != nil || !strings.Contains(status, "Status: Enabled") {
		return false, err
	}
	held, err := hasPFToken(p.log.Firewall.Token)
	if err != nil || !held {
		return false, err
	}
	root, err := pf("-s", "rules")
	if err != nil || !hasFilterHook(root) {
		return false, err
	}
	actual, err := anchorRules(p.cfg)
	return actual != "" && actual == f.readback, err
}

func enablePF(p *policy) error {
	held, err := hasPFToken(p.log.Firewall.Token)
	if err != nil || held {
		return err
	}
	lock := p.store.lock
	if err = lock.Truncate(0); err != nil {
		return err
	}
	if _, err = lock.Seek(0, io.SeekStart); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/pfctl", "-E")
	cmd.Stdout, cmd.Stderr = lock, lock
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("pfctl -E: %w", err)
	}
	token, err := tokenReceipt(lock)
	if err != nil {
		return err
	}
	if token == 0 {
		return errors.New("tunx: pfctl -E did not return a reference token")
	}
	p.log.Firewall.Token = token
	return p.save()
}

func tokenReceipt(lock *os.File) (uint64, error) {
	stat, err := lock.Stat()
	if err != nil {
		return 0, err
	}
	output, err := io.ReadAll(io.NewSectionReader(lock, 0, stat.Size()))
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(output), "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "Token")
		if !ok {
			continue
		}
		return strconv.ParseUint(strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(value), ":")), 10, 64)
	}
	return 0, nil
}

// loadAnchor replaces the policy anchor's filter rules. The optimizer would
// fold the protocol lists into tables, which -R forbids: pfctl then reports
// the failure but exits zero with the anchor flushed.
func loadAnchor(p *policy, rules string) error {
	_, err := runPF(p.store.lock, rules, "-o", "none", "-R", "-a", anchor(p.cfg), "-f", "-")
	return err
}

func (f *firewall) replace(p *policy, peers []netip.AddrPort, block bool) error {
	root, err := pf("-s", "rules")
	if err != nil {
		return err
	}
	rules, err := pfRules(p, peers, block)
	if err != nil {
		return err
	}
	if !p.log.Anchor {
		existing, e := anchorRules(p.cfg)
		if e != nil {
			return e
		}
		if strings.TrimSpace(existing) != "" {
			return errors.New("tunx: PF anchor already contains foreign rules")
		}
		p.log.Anchor = true
		if err = p.save(); err != nil {
			p.log.Anchor = false
			return err
		}
	}
	// Journal the claim first: cleanup then also removes the hook.
	if !hasFilterHook(root) {
		if err = installFilterHook(); err != nil {
			return err
		}
	}
	if err = enablePF(p); err != nil {
		return err
	}
	if err = loadAnchor(p, rules); err != nil {
		return err
	}
	// Save the kernel's expanded representation for subsequent drift checks.
	canonical, err := anchorRules(p.cfg)
	if err == nil && strings.TrimSpace(canonical) == "" {
		err = errors.New("tunx: PF anchor missing after replacement")
	}
	if err == nil {
		err = disconnectPFStates(p, peers, block)
	}
	if err != nil {
		undo := loadAnchor(p, f.rules)
		return errors.Join(err, undo)
	}
	f.rules, f.readback = rules, canonical
	return nil
}
func (*firewall) close(p *policy) error {
	if !p.log.Anchor {
		return nil
	}
	if _, err := flushAnchor(p); err != nil {
		return err
	}
	p.log.Anchor = false
	return p.save()
}
