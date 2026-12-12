package routedrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The 64-bit Darwin net/pfvar.h ABI. Use the same requests as pfctl for
// operations its command line cannot express without changing unrelated rules
// or killing connections to other ports on the same pair of hosts.
func pfIO[T any](fd int, number uintptr, arg *T) error {
	request := 0xc0004400 | unsafe.Sizeof(*arg)<<16 | number
	// IoctlSetInt passes a machine word through libSystem. Pin the PF
	// argument for the entire call, including any Go stack growth in x/sys.
	var pin runtime.Pinner
	pin.Pin(arg)
	defer pin.Unpin()
	return unix.IoctlSetInt(fd, uint(request), int(uintptr(unsafe.Pointer(arg)))) //nolint:gosec // G103: PF expects the address of this pinned ABI-sized buffer.
}

type pfRule struct {
	action, ticket, poolTicket, nr uint32
	_                              [1024]byte // anchor path (root)
	call                           [1024]byte
	_                              [1040]byte // struct pf_rule, kept as fetched
}

// installFilterHook makes anchor "tunx/*" the first root filter rule. Rules
// in the host ruleset ahead of it (the com.apple anchors on a stock macOS)
// could otherwise end evaluation with a quick pass before the guard sees the
// packet, so its position is part of the guard's contract.
func installFilterHook() error {
	fd, err := unix.Open("/dev/pf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	// Get the active filter ticket first. A concurrent root replacement
	// invalidates it, leaving that writer's ruleset intact.
	var rule pfRule
	if err = pfIO(fd, 6, &rule); err != nil {
		return err
	} // DIOCGETRULES (PF_PASS)
	root, err := pf("-s", "rules")
	if err != nil || hasFilterHook(root) {
		return err
	}
	var pool struct {
		action, ticket uint32
		_              [1128]byte
	}
	if err = pfIO(fd, 51, &pool); err != nil {
		return err
	} // DIOCBEGINADDRS
	rule.action, rule.poolTicket = 1, pool.ticket // PF_CHANGE_ADD_HEAD
	copy(rule.call[:], "tunx/*")
	// Darwin's rtableid is an interface scope; zero (IFSCOPE_NONE) is unset.
	return pfIO(fd, 26, &rule) // DIOCCHANGERULE
}

// removeFilterHook deletes every root filter rule that calls "tunx/*". A
// concurrent root change invalidates the ticket and fails the removal; a
// policy that loses its hook to a race restores it on its next drift check.
func removeFilterHook() error {
	fd, err := unix.Open("/dev/pf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	for {
		var rules pfRule
		if err = pfIO(fd, 6, &rules); err != nil {
			return err
		} // DIOCGETRULES (PF_PASS)
		found := false
		for i := range rules.nr {
			rule := pfRule{ticket: rules.ticket, nr: i}
			if err = pfIO(fd, 7, &rule); err != nil {
				return err
			} // DIOCGETRULE
			if string(bytes.TrimRight(rule.call[:], "\x00")) != "tunx/*" {
				continue
			}
			// The fetched body selects the filter ruleset for the change.
			rule.action, rule.ticket, rule.nr = 5, rules.ticket, i // PF_CHANGE_REMOVE
			if err = pfIO(fd, 26, &rule); err != nil {
				return err
			} // DIOCCHANGERULE
			found = true
			break
		}
		if !found {
			return nil
		}
	}
}

// Both DIOCGETSTATES and DIOCGETSTARTERS take a byte length and a buffer.
// Leave one spare entry to detect truncation if the list grew between calls.
func pfEntries(fd int, command uintptr, stride int) ([]byte, error) {
	var req struct {
		length int32
		data   *byte
	}
	for {
		if err := pfIO(fd, command, &req); err != nil {
			return nil, err
		}
		n := int(req.length)
		if n < 0 || n%stride != 0 || n > math.MaxInt32-stride {
			return nil, errors.New("tunx: invalid PF snapshot size")
		}
		if n == 0 {
			return nil, nil
		}
		buf := make([]byte, n+stride)
		req.length, req.data = int32(len(buf)), &buf[0]
		if err := pfIO(fd, command, &req); err != nil {
			return nil, err
		}
		n = int(req.length)
		if n < 0 || n > len(buf) || n%stride != 0 {
			return nil, errors.New("tunx: invalid PF snapshot size")
		}
		if n < len(buf) {
			return buf[:n], nil
		}
		req.length, req.data = 0, nil
	}
}

func hasPFToken(token uint64) (bool, error) {
	if token == 0 {
		return false, nil
	}
	fd, err := unix.Open("/dev/pf", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	const stride = 84 // packed pfioc_token
	tokens, err := pfEntries(fd, 5, stride)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	for i := 0; i < len(tokens); i += stride {
		if binary.NativeEndian.Uint64(tokens[i:]) == token {
			return true, nil
		}
	}
	return false, err
}

// Packed pfsync_state offsets from Darwin net/pfvar.h.
const (
	pfStateSize   = 297
	pfInterface   = 8
	pfLAN         = 24
	pfExternalLAN = 72
	pfFamily      = 282
	pfProtocol    = 284
	pfDirection   = 285
	pfVariant     = 291
	pfOut         = 2
)

// pfioc_state_addr_kill and pfioc_state_kill. PF compares network-order
// addresses and transport selectors against the state's original LAN tuple.
type pfKillEndpoint struct {
	addr, mask [16]byte
	_          [20]byte // pf_addr_wrap union/padding, reserved bytes and negation
	xport      [4]byte
	op         uint8
	_          [7]byte
}
type pfKill struct {
	family, proto, variant uint8
	_                      [5]byte
	src, dst               pfKillEndpoint
	iface                  [16]byte
	_                      [64]byte // rule owner
}

func stateKill(p *policy, peers []netip.AddrPort, block bool, state []byte) (kill pfKill, conflict bool) {
	// The key's LAN endpoints are the original tuple, including for NAT.
	if state[pfDirection] != pfOut {
		return kill, false
	} // PF_OUT
	iface := string(bytes.TrimRight(state[pfInterface:pfLAN], "\x00"))
	if iface == "lo0" {
		return kill, false
	}
	for _, r := range p.links {
		if iface == r.name {
			return kill, false
		}
	}
	af, proto := state[pfFamily], state[pfProtocol]
	src, dst := state[pfLAN:pfLAN+24], state[pfExternalLAN:pfExternalLAN+24]
	addrSize := 16
	if af == unix.AF_INET {
		addrSize = 4
	}
	remote, _ := netip.AddrFromSlice(dst[:addrSize])
	if remote.IsLoopback() {
		return kill, false
	}
	port := binary.BigEndian.Uint16(dst[16:])
	transport := proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP
	if !block && (!transport || port != 53) || transport && slices.Contains(peers, netip.AddrPortFrom(remote, port)) {
		return kill, false
	}
	if proto == unix.IPPROTO_UDP {
		local := binary.BigEndian.Uint16(src[16:])
		if (af == unix.AF_INET && local >= 67 && local <= 68 && port >= 67 && port <= 68) ||
			(af == unix.AF_INET6 && local >= 546 && local <= 547 && port >= 546 && port <= 547) {
			return kill, false
		}
	}
	kill.family, kill.proto, kill.variant = af, proto, state[pfVariant]
	fill := func(field *pfKillEndpoint, host []byte) {
		copy(field.addr[:], host[:addrSize])
		for i := range addrSize {
			field.mask[i] = 255
		}
		copy(field.xport[:], host[16:20])
		if transport || proto == unix.IPPROTO_ICMP || proto == unix.IPPROTO_ICMPV6 {
			field.op = 2
		} // PF_OP_EQ
	}
	fill(&kill.src, src)
	fill(&kill.dst, dst)
	copy(kill.iface[:], state[pfInterface:pfLAN])
	return kill, true
}

func disconnectPFStates(p *policy, peers []netip.AddrPort, block bool) error {
	fd, err := unix.Open("/dev/pf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	states, err := pfEntries(fd, 25, pfStateSize)
	if err != nil {
		return err
	}
	for i := 0; i < len(states); i += pfStateSize {
		kill, conflict := stateKill(p, peers, block, states[i:i+pfStateSize])
		if conflict {
			if err = pfIO(fd, 41, &kill); err != nil {
				return err
			}
		} // DIOCKILLSTATES
	}
	return nil
}
