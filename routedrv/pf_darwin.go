package routedrv

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/djylb/tunx"
)

type firewall struct{ rules string }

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
	if strings.TrimSpace(rules) == "" {
		return 0, nil
	}
	_, err = runPF(p.store.lock, "", "-a", anchor(p.cfg), "-F", "rules")
	if err != nil {
		return 0, err
	}
	return len(strings.Split(strings.TrimSpace(rules), "\n")), nil
}

// The first root filter hook dispatches to tunx policies. A non-quick
// tagging rule leaves the rest of the host ruleset in force for exceptions.
func pfRules(p *policy, peers []netip.AddrPort, block bool) (string, error) {
	tag := "tunx_" + strconv.FormatUint(uint64(p.cfg.PriorityBase), 10)
	var b strings.Builder
	fmt.Fprintf(&b, "pass out on lo0 all no state tag %s\n", tag)
	for _, id := range sortedLinks(p) {
		name := p.links[id].name
		// Only identifiers suitable for the PF grammar may enter a rule.
		for _, ch := range name {
			valid := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_'
			if !valid {
				return "", errors.New("tunx: invalid PF interface name")
			}
		}
		fmt.Fprintf(&b, "pass out on %s all no state tag %s\n", name, tag)
	}
	for _, peer := range peers {
		fmt.Fprintf(&b, "pass out proto { tcp udp } from any to %s port = %d user = %d no state tag %s\n", peer.Addr(), peer.Port(), os.Geteuid(), tag)
	}
	if block {
		fmt.Fprintf(&b, "block drop out quick all ! tagged %s\n", tag)
	} else {
		fmt.Fprintf(&b, "block drop out quick proto { tcp udp } from any to any port = 53 ! tagged %s\n", tag)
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

func (f *firewall) replace(p *policy, peers []netip.AddrPort, block bool) error {
	status, err := pf("-s", "info")
	if err != nil {
		return err
	}
	if !strings.Contains(status, "Status: Enabled") {
		return errors.New("tunx: enable PF before opening the exit guard")
	}
	root, err := pf("-s", "rules")
	if err != nil {
		return err
	}
	if !hasFilterHook(root) {
		return errors.New(`tunx: the first PF filter rule must be anchor "tunx/*"`)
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
	if _, err = runPF(p.store.lock, rules, "-R", "-a", anchor(p.cfg), "-f", "-"); err != nil {
		return err
	}
	// PF consults states before filter rules. A floating or physical-link
	// state could otherwise bypass a newly enabled block. Leave these states
	// to their owner and restore the previous rules if a conflict is live.
	states, err := pf("-s", "states")
	if err == nil {
		for line := range strings.SplitSeq(strings.TrimSpace(states), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] == "lo0" {
				continue
			}
			onTunnel := false
			for _, r := range p.links {
				if fields[0] == r.name {
					onTunnel = true
					break
				}
			}
			if !onTunnel && (block || strings.Contains(line, ":53 ") || strings.Contains(line, "[53]")) {
				err = errors.New("tunx: a pre-existing PF state can bypass the requested guard")
				break
			}
		}
	}
	if err != nil {
		_, undo := runPF(p.store.lock, f.rules, "-R", "-a", anchor(p.cfg), "-f", "-")
		return errors.Join(err, undo)
	}
	f.rules = rules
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
