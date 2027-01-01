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

	"github.com/djylb/tunx"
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
	action     uint32
	_          uint32 // ticket, kept from DIOCGETRULES
	poolTicket uint32
	_          uint32     // nr
	_          [1024]byte // anchor path (root)
	call       [1024]byte
	rule       [1040]byte // struct pf_rule, kept as fetched but for its action
}

const pfRuleAction = 1004 // of the action within struct pf_rule

// Actions of struct pf_rule. They select the ruleset.
const (
	pfFilter   = 0 // PF_PASS
	pfRedirect = 8 // PF_RDR
)

// installHook makes anchor "tunx/*" the first root rule of a ruleset. Rules
// in the host ruleset ahead of it (the com.apple anchors on a stock macOS)
// could otherwise end evaluation with a quick pass before the guard sees the
// packet, so its position is part of the guard's contract. The hook stays
// after cleanup: an empty wildcard anchor matches nothing, and PF offers no
// removal that verifies the rule's identity (DIOCCHANGERULE removes by index
// under a ticket a concurrent ruleset load can reproduce).
//
// A redirection hook changes nothing for other packets either: an anchor
// without a match leaves the evaluation to the rules behind it.
func installHook(action uint8) error {
	fd, err := unix.Open("/dev/pf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	// Get the active filter ticket first. A concurrent root replacement
	// invalidates it, leaving that writer's ruleset intact.
	list, present := "rules", hasFilterHook
	if action == pfRedirect {
		list, present = "nat", hasRedirectHook
	}
	var rule pfRule
	rule.rule[pfRuleAction] = action
	if err = pfIO(fd, 6, &rule); err != nil {
		return err
	} // DIOCGETRULES
	root, err := pf("-s", list)
	if err != nil || present(root) {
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
	return killOf(state, src, dst), true
}

// killOf selects exactly this state, with the addresses in the order given.
func killOf(state, src, dst []byte) (kill pfKill) {
	af, proto := state[pfFamily], state[pfProtocol]
	addrSize := 16
	if af == unix.AF_INET {
		addrSize = 4
	}
	kill.family, kill.proto, kill.variant = af, proto, state[pfVariant]
	fill := func(field *pfKillEndpoint, host []byte) {
		copy(field.addr[:], host[:addrSize])
		for i := range addrSize {
			field.mask[i] = 255
		}
		copy(field.xport[:], host[16:20])
		switch proto {
		case unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
			field.op = 2 // PF_OP_EQ
		}
	}
	fill(&kill.src, src)
	fill(&kill.dst, dst)
	copy(kill.iface[:], state[pfInterface:pfLAN])
	return kill
}

func disconnectPFStates(p *policy, peers []netip.AddrPort, block bool) error {
	return killStates(func(state []byte) []pfKill {
		if kill, conflict := stateKill(p, peers, block, state); conflict {
			return []pfKill{kill}
		}
		return nil
	})
}

// hangUp ends the connections that came in to listeners.
func hangUp(listeners []tunx.Listener) error {
	return killStates(func(state []byte) []pfKill {
		if kill, ok := inboundKill(listeners, state); ok {
			return []pfKill{kill}
		}
		return nil
	})
}

func inboundKill(listeners []tunx.Listener, state []byte) (pfKill, bool) {
	if state[pfDirection] == pfOut {
		return pfKill{}, false
	}
	near, far := state[pfLAN:pfLAN+24], state[pfExternalLAN:pfExternalLAN+24]
	size := 16
	if state[pfFamily] == unix.AF_INET {
		size = 4
	}
	local, _ := netip.AddrFromSlice(near[:size])
	at := netip.AddrPortFrom(local, binary.BigEndian.Uint16(near[16:]))
	for _, l := range listeners {
		proto, a := byte(unix.IPPROTO_TCP), l.Addr.Addr()
		if l.UDP {
			proto = unix.IPPROTO_UDP
		}
		if state[pfProtocol] == proto && (l.Addr == at || a.IsUnspecified() && l.Addr.Port() == at.Port() && (a.Is6() || local.Is4())) {
			return killOf(state, far, near), true
		}
	}
	return pfKill{}, false
}

func killStates(choose func(state []byte) []pfKill) error {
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
		for _, kill := range choose(states[i : i+pfStateSize]) {
			if err = pfIO(fd, 41, &kill); err != nil {
				return err
			}
		} // DIOCKILLSTATES
	}
	return nil
}
