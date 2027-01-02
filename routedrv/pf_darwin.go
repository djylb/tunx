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

// firewall is the one rule group of a policy. It holds the steering of every
// router, then the guard.
type firewall struct {
	guard           *guardRules
	steer           map[uint64]steerList           // by link
	known           map[string][]netip.Prefix      // ranges of the last readable host table
	unread          error                          // why known is in use
	load            func(*firewall, *policy) error // replaced in tests
	rules, readback string
	redirects       string // in force, as written
	redirected      string // and as the system lists them
}

type guardRules struct {
	peers []netip.AddrPort
	block bool
}

type firewallJournal struct {
	// Steer are the rules that may be in force, for the connections of a
	// crashed run. Rest is what RecoverFailOpen leaves of the group.
	Steer []steerRule `json:"steer,omitempty"`
	Rest  string      `json:"rest,omitempty"`
	// Block is set while Rest has the block of a guard.
	Block bool `json:"block,omitempty"`
	// Redirect is set from before the first redirection is in force.
	Redirect bool   `json:"redirect,omitempty"`
	Token    uint64 `json:"token"`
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

func anchorRules(c tunx.RouteConfig) (string, error) { return anchorList(c, "rules") }

func anchorList(c tunx.RouteConfig, kind string) (string, error) {
	names, err := pf("-v", "-s", "Anchors")
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Fields(names), anchor(c)) {
		return "", nil
	}
	return pf("-a", anchor(c), "-s", kind)
}

func flushRedirects(p *policy) error {
	if !p.log.Firewall.Redirect {
		return nil
	}
	if _, err := runPF(p.store.lock, "", "-a", anchor(p.cfg), "-F", "nat"); err != nil {
		return err
	}
	p.log.Firewall.Redirect = false
	return nil
}

func flushAnchor(p *policy) (int, error) {
	if err := flushRedirects(p); err != nil {
		return 0, err
	}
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
	if err = disconnectSteered(p.log.Firewall.Steer, nil, false); err != nil {
		return count, err
	}
	p.log.Firewall.Steer, p.log.Firewall.Rest, p.log.Firewall.Block = nil, "", false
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
	return count, p.store.lock.Truncate(0)
}

// The first root filter hook dispatches to tunx policies. A non-quick
// tagging rule leaves the rest of the host ruleset in force for exceptions.
func pfRules(p *policy, peers []netip.AddrPort, block bool) (string, error) {
	tag := "tunx_" + strconv.FormatUint(uint64(p.cfg.PriorityBase), 10)
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "pass out on lo0 all no state tag %s\n", tag)
	for _, id := range sortedLinks(p) {
		name := p.links[id].name
		if !pfName(name) {
			return "", errPFName
		}
		_, _ = fmt.Fprintf(&b, "pass out on %s all no state tag %s\n", name, tag)
	}
	for _, peer := range peers {
		_, _ = fmt.Fprintf(&b, "pass out proto { tcp udp } from any to %s port = %d user = %d no state tag %s\n", peer.Addr(), peer.Port(), os.Geteuid(), tag)
	}
	if block {
		// What the host itself sends to steered senders does not leave.
		for _, s := range p.firewall.steered() {
			_, _ = fmt.Fprintf(&b, "pass out on %s %s from any to %s no state tag %s\n", s.Interface, pfFamilyName(s.Source), s.Source, tag)
		}
		_, _ = fmt.Fprintf(&b, "pass out inet6 proto 58 all icmp6-type { 133 134 135 136 } no state tag %s\n", tag)
		_, _ = fmt.Fprintf(&b, "pass out inet proto udp from any port 67:68 to any port 67:68 no state tag %s\n", tag)
		_, _ = fmt.Fprintf(&b, "pass out inet6 proto udp from any port 546:547 to any port 546:547 no state tag %s\n", tag)
	}
	if !block || len(p.live.LocalNetworks) != 0 { // no resolver there either
		_, _ = fmt.Fprintf(&b, "block drop out quick proto { tcp udp } from any to any port = 53 ! tagged %s\n", tag)
	}
	if block {
		for _, n := range p.live.LocalNetworks {
			_, _ = fmt.Fprintf(&b, "pass out %s from any to %s no state tag %s\n", pfFamilyName(n), n, tag)
		}
		_, _ = fmt.Fprintf(&b, "block drop out quick all ! tagged %s\n", tag)
	}
	return b.String(), nil
}

// hasRedirectHook looks for the anchor ahead of the other redirections, of
// which the first match counts.
func hasRedirectHook(rules string) bool {
	for line := range strings.SplitSeq(rules, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "rdr") {
			return line == `rdr-anchor "tunx/*" all` || line == `rdr-anchor "tunx/*"`
		}
	}
	return false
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
	// The addresses and routes of the host may have changed since.
	if rules, _, e := f.render(p); e != nil || rules != f.rules {
		return false, e
	}
	if ok, e := f.redirectsIntact(p); e != nil || !ok {
		return false, e
	}
	if f.rules == "" {
		return true, nil
	}
	actual, err := anchorRules(p.cfg)
	return actual != "" && actual == f.readback, err
}

func (f *firewall) redirectsIntact(p *policy) (bool, error) {
	if f.redirectText() != f.redirects {
		return false, nil
	}
	if f.redirects == "" {
		return true, nil
	}
	root, err := pf("-s", "nat")
	if err != nil || !hasRedirectHook(root) {
		return false, err
	}
	actual, err := anchorList(p.cfg, "nat")
	return actual == f.redirected, err
}

// redirectText writes the redirections of every router once.
func (f *firewall) redirectText() string {
	var lines []string
	for _, s := range f.steered() {
		for _, r := range s.Redirects {
			line := fmt.Sprintf("rdr on %s %s proto { tcp udp } from %s to %s port = %d -> %s port %d\n", s.Interface, pfFamilyName(s.Source), s.Source, r.To.Addr(), r.To.Port(), r.Listener.Addr(), r.Listener.Port())
			if !slices.Contains(lines, line) {
				lines = append(lines, line)
			}
		}
	}
	return strings.Join(lines, "")
}

// redirect brings the redirections of the policy into force. Ended, they
// leave the connections under way alone: each name server query is one.
func (f *firewall) redirect(p *policy) error {
	text := f.redirectText()
	if text == "" {
		f.redirects, f.redirected = "", ""
		if !p.log.Firewall.Redirect {
			return nil
		}
		if err := flushRedirects(p); err != nil {
			return err
		}
		return p.save()
	}
	if ok, err := f.redirectsIntact(p); err == nil && ok {
		return nil
	}
	root, err := pf("-s", "nat")
	if err != nil {
		return err
	}
	if !hasRedirectHook(root) {
		if err = installHook(pfRedirect); err != nil {
			return err
		}
	}
	if !p.log.Firewall.Redirect {
		p.log.Firewall.Redirect = true
		if err = p.save(); err != nil {
			p.log.Firewall.Redirect = false
			return err
		}
	}
	if _, err = runPF(p.store.lock, text, "-N", "-a", anchor(p.cfg), "-f", "-"); err != nil {
		return err
	}
	canonical, err := anchorList(p.cfg, "nat")
	if err == nil && strings.TrimSpace(canonical) == "" {
		err = errors.New("tunx: PF redirections missing after replacement")
	}
	if err != nil {
		return err
	}
	f.redirects, f.redirected = text, canonical
	return nil
}

func enablePF(p *policy) error {
	lock := p.store.lock
	if p.log.Firewall.Token == 0 { // an owner that ended before it wrote it down
		var err error
		if p.log.Firewall.Token, err = tokenReceipt(lock); err != nil {
			return err
		}
	}
	held, err := hasPFToken(p.log.Firewall.Token)
	if err != nil || held {
		return err
	}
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
	old := f.guard
	f.guard = &guardRules{peers: slices.Clone(peers), block: block}
	if err := f.apply(p); err != nil {
		f.guard = old
		return err
	}
	return nil
}

// render writes the rules the policy wants now, the steering first. Trouble
// with that never holds back the guard.
func (f *firewall) render(p *policy) (string, []steerRule, error) {
	steer := f.steerRules(p)
	if f.guard == nil {
		return steerText(steer), steer, nil
	}
	guard, err := pfRules(p, f.guard.peers, f.guard.block)
	return steerText(steer) + f.listenText(p) + guard, steer, err
}

// listenText admits connections to the listeners by state: the replies never
// reach the rules, and nothing else of the listener passes them. The rules of
// the host come later and still decide whether the connection may come in.
func (f *firewall) listenText(p *policy) string {
	if f.guard == nil || !f.guard.block {
		return ""
	}
	var b strings.Builder
	for _, l := range p.live.Listeners {
		family, to, proto, flags := "", "any", "tcp", " flags S/SA"
		if a := l.Addr.Addr(); !a.IsUnspecified() {
			family, to = pfFamilyName(netip.PrefixFrom(a, a.BitLen()))+" ", a.String()
		} else if a.Is4() {
			family = "inet "
		}
		if l.UDP {
			proto, flags = "udp", ""
		}
		_, _ = fmt.Fprintf(&b, "pass in %sproto %s from any to %s port = %d%s keep state\n", family, proto, to, l.Addr.Port(), flags)
	}
	return b.String()
}

// rest is what stays of the rules when the process ends without closing.
func (f *firewall) rest(p *policy, rules string, steer []steerRule) string {
	rest := steerText(retained(steer))
	if f.guard != nil && f.guard.block {
		rest += strings.TrimPrefix(rules, steerText(steer)+f.listenText(p))
	}
	return rest
}

func (f *firewall) apply(p *policy) error {
	if f.load != nil {
		return f.load(f, p)
	}
	rules, steer, err := f.render(p)
	if err != nil {
		return err
	}
	if rules == "" && f.redirectText() == "" {
		return f.withdraw(p)
	}
	root, err := pf("-s", "rules")
	if err != nil {
		return err
	}
	if !p.log.Anchor {
		existing, e := anchorRules(p.cfg)
		if e != nil {
			return e
		}
		translations, e := anchorList(p.cfg, "nat")
		if e != nil {
			return e
		}
		if strings.TrimSpace(existing+translations) != "" {
			return errors.New("tunx: PF anchor already contains foreign rules")
		}
		p.log.Anchor = true
		if err = p.save(); err != nil {
			p.log.Anchor = false
			return err
		}
	}
	// Without the rules in force connections took the way of the host.
	lapsed := !hasFilterHook(root)
	if !lapsed {
		actual, e := anchorRules(p.cfg)
		lapsed = e != nil || actual == "" || actual != f.readback
	}
	if !hasFilterHook(root) {
		if err = installHook(pfFilter); err != nil {
			return err
		}
	}
	if err = enablePF(p); err != nil {
		return err
	}
	// Written ahead: what was steered until now, and what will be.
	old := p.log.Firewall
	rest := f.rest(p, rules, steer)
	if rest != old.Rest || !slices.Equal(steer, old.Steer) {
		p.log.Firewall.Steer, p.log.Firewall.Rest = slices.Concat(old.Steer, steer), rest
		p.log.Firewall.Block = f.guard != nil && f.guard.block
		if err = p.save(); err != nil {
			p.log.Firewall = old
			return err
		}
	}
	if err = loadAnchor(p, rules); err != nil {
		return err
	}
	// Save the kernel's expanded representation for subsequent drift checks.
	canonical, err := anchorRules(p.cfg)
	if err == nil && rules != "" && strings.TrimSpace(canonical) == "" {
		err = errors.New("tunx: PF anchor missing after replacement")
	}
	if err == nil && f.guard != nil {
		err = disconnectPFStates(p, f.guard.peers, f.guard.block)
	}
	if err == nil {
		err = disconnectSteered(old.Steer, steer, lapsed)
	}
	if err == nil {
		err = f.redirect(p)
	}
	if err != nil {
		undo := loadAnchor(p, f.rules)
		return errors.Join(err, undo)
	}
	f.rules, f.readback = rules, canonical
	if !slices.Equal(p.log.Firewall.Steer, steer) {
		p.log.Firewall.Steer = steer
		return p.save()
	}
	return nil
}

// close ends the guard. The steering stays until its routers close.
func (f *firewall) close(p *policy) error {
	old := f.guard
	f.guard = nil
	if err := f.apply(p); err != nil {
		f.guard = old
		return err
	}
	return nil
}

func (f *firewall) withdraw(p *policy) error {
	f.rules, f.readback, f.redirects, f.redirected = "", "", "", ""
	if !p.log.Anchor {
		return nil
	}
	if _, err := flushAnchor(p); err != nil {
		return err
	}
	p.log.Anchor = false
	return p.save()
}
