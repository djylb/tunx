//go:build darwin

package tundrv

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Keep a separate supplemental resolver in the SystemConfiguration
// dynamic store. No physical network service's preferences are changed.
func (p *platform) dnsKey() string {
	return "State:/Network/Service/tunx-" + strconv.Itoa(p.index) + "/DNS"
}

func scutil(input string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(input + "\nquit\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("scutil: %w: %s", err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func (p *platform) DNS() ([]netip.Addr, error) {
	out, err := scutil("show " + p.dnsKey())
	if err != nil {
		return nil, err
	}
	if strings.Contains(out, "No such key") {
		return nil, nil
	}
	_, list, ok := strings.Cut(out, "ServerAddresses : <array> {")
	if !ok {
		return nil, fmt.Errorf("unexpected scutil DNS response: %s", out)
	}
	rows, _, ok := strings.Cut(list, "}")
	if !ok {
		return nil, errors.New("incomplete scutil DNS response")
	}
	var servers []netip.Addr
	for row := range strings.Lines(strings.TrimSpace(rows)) {
		_, ip, found := strings.Cut(row, " : ")
		if !found {
			return nil, fmt.Errorf("invalid scutil DNS row: %s", row)
		}
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return nil, err
		}
		servers = append(servers, a)
	}
	return servers, nil
}

func (p *platform) SetDNS(servers []netip.Addr) error {
	input := "remove " + p.dnsKey()
	if len(servers) > 0 {
		ips := make([]string, len(servers))
		for i, a := range servers {
			ips[i] = a.String()
		}
		input = "d.init\nd.add ServerAddresses * " + strings.Join(ips, " ") +
			"\nd.add SupplementalMatchDomains * \"\"\nd.add InterfaceName " + p.name + "\nset " + p.dnsKey()
	}
	out, err := scutil(input)
	if err != nil {
		return err
	}
	if out != "" && (len(servers) != 0 || !strings.Contains(out, "No such key")) {
		return fmt.Errorf("scutil DNS: %s", out)
	}
	return nil
}
