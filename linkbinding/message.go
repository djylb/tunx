package linkbinding

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

// Version identifies one offer generation of a link. Valid versions are
// nonzero and below 2^62. Each new offer increments the version.
type Version uint64

const maxVersion Version = 1<<62 - 1

func (v Version) valid() bool { return v != 0 && v <= maxVersion }

// NewVersion draws a nonzero initial generation for a new link. A nil
// reader uses the system cryptographic random source.
func NewVersion(r io.Reader) (Version, error) {
	if r == nil {
		r = rand.Reader
	}
	var nonce [8]byte
	if _, err := io.ReadFull(r, nonce[:]); err != nil {
		return 0, err
	}
	return Version(binary.BigEndian.Uint64(nonce[:])>>2 | 1), nil
}

// Message is a complete control message. Offer is nil for a receipt. The
// receiving role distinguishes an acknowledgement from its echo.
//
// AppendBinary and MarshalBinary keep value receivers so a literal or a map
// element encodes without being addressable, as with time.Time and
// netip.Addr; UnmarshalBinary must write through a pointer.
type Message struct {
	Offer   *Snapshot
	Version Version
}

// Message kinds: the first byte of an encoded message. They are part of the
// wire contract. The codec produces and accepts only these two values, so a
// transport that shares the channel with its own messages can dispatch on
// the first byte and use any other value for them.
const (
	// ReceiptKind starts a receipt (an acknowledgement or its echo).
	ReceiptKind byte = 0
	// OfferKind starts an offer.
	OfferKind byte = 1
)

const (
	versionSize = 8
	receiptSize = 1 + versionSize
	// Address kinds precede each address.
	addrNone byte = 0
	addrV4   byte = 4
	addrV6   byte = 6
)

// AppendBinary appends the encoding of m to b. A receipt is a zero byte and
// the big-endian version. An offer is a one byte, the version and the
// snapshot. It fails with ErrInvalid for an out-of-range version or an
// invalid snapshot.
//
//goland:noinspection GoMixedReceiverTypes
func (m Message) AppendBinary(b []byte) ([]byte, error) {
	if !m.Version.valid() || m.Offer != nil && !m.Offer.valid() {
		return b, ErrInvalid
	}
	if m.Offer == nil {
		return binary.BigEndian.AppendUint64(append(b, ReceiptKind), uint64(m.Version)), nil
	}
	s := m.Offer
	b = binary.BigEndian.AppendUint64(append(b, OfferKind), uint64(m.Version))
	for _, t := range []time.Time{s.Expires4, s.Preferred6, s.Valid6} {
		var sec int64
		if !t.IsZero() {
			sec = t.Unix()
		}
		b = binary.AppendVarint(b, sec)
	}
	b = appendAddr(b, s.Server)
	b = binary.AppendUvarint(b, uint64(len(s.Addresses)))
	for _, p := range s.Addresses {
		b = append(b, addrKind(p.Addr()))
		b, _ = p.AppendBinary(b) // valid() admits only unzoned addresses
	}
	for _, list := range [][]netip.Addr{s.Gateways, s.DNS} {
		b = binary.AppendUvarint(b, uint64(len(list)))
		for _, ip := range list {
			b = appendAddr(b, ip)
		}
	}
	return b, nil
}

// MarshalBinary returns the encoding described at AppendBinary.
//
//goland:noinspection GoMixedReceiverTypes
func (m Message) MarshalBinary() ([]byte, error) { return m.AppendBinary(nil) }

func addrKind(ip netip.Addr) byte {
	switch {
	case ip.Is4():
		return addrV4
	case ip.Is6():
		return addrV6
	}
	return addrNone
}

func appendAddr(b []byte, ip netip.Addr) []byte {
	b = append(b, addrKind(ip))
	switch {
	case ip.Is4():
		a := ip.As4()
		return append(b, a[:]...)
	case ip.Is6():
		a := ip.As16()
		return append(b, a[:]...)
	}
	return b
}

type reader struct {
	b  []byte
	ok bool
}

func (r *reader) take(n int) []byte {
	if !r.ok || len(r.b) < n {
		r.ok = false
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) version() Version {
	if b := r.take(versionSize); b != nil {
		return Version(binary.BigEndian.Uint64(b))
	}
	return 0
}

// count reads an element count. Every element needs at least one byte.
func (r *reader) count() uint64 {
	n, size := binary.Uvarint(r.b)
	if !r.ok || size <= 0 || size != len(binary.AppendUvarint(nil, n)) || n > uint64(len(r.b[size:])) {
		r.ok = false
		return 0
	}
	r.b = r.b[size:]
	return n
}

// addrSize returns the length of an address of the given kind.
func (r *reader) addrSize() int {
	kind := r.take(1)
	switch {
	case kind == nil:
	case kind[0] == addrV4:
		return net.IPv4len
	case kind[0] == addrV6:
		return net.IPv6len
	case kind[0] != addrNone:
		r.ok = false
	}
	return 0
}

func (r *reader) addr() netip.Addr {
	ip, _ := netip.AddrFromSlice(r.take(r.addrSize()))
	return ip
}

func (r *reader) prefix() netip.Prefix {
	var p netip.Prefix
	n := r.addrSize()
	if n == 0 || p.UnmarshalBinary(r.take(n+1)) != nil {
		r.ok = false
	}
	return p
}

func (r *reader) deadline() time.Time {
	sec, size := binary.Varint(r.b)
	if !r.ok || size <= 0 || size != len(binary.AppendVarint(nil, sec)) || sec < 0 || sec > maxSeconds {
		r.ok = false
		return time.Time{}
	}
	r.b = r.b[size:]
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// UnmarshalBinary decodes one complete message encoded by AppendBinary. It
// fails with ErrInvalid for a malformed message, an out-of-range version or
// an invalid snapshot, and leaves m unchanged.
//
//goland:noinspection GoMixedReceiverTypes
func (m *Message) UnmarshalBinary(data []byte) error {
	if len(data) < receiptSize {
		return ErrInvalid
	}
	r := reader{b: data[1:], ok: true}
	out := Message{Version: r.version()}
	switch data[0] {
	case ReceiptKind:
	case OfferKind:
		s := &Snapshot{Expires4: r.deadline(), Preferred6: r.deadline(), Valid6: r.deadline(), Server: r.addr()}
		for range r.count() {
			s.Addresses = append(s.Addresses, r.prefix())
		}
		for _, list := range []*[]netip.Addr{&s.Gateways, &s.DNS} {
			for range r.count() {
				*list = append(*list, r.addr())
			}
		}
		out.Offer = s
	default:
		return ErrInvalid
	}
	if !r.ok || len(r.b) != 0 || !out.Version.valid() || out.Offer != nil && !out.Offer.valid() {
		return ErrInvalid
	}
	*m = out
	return nil
}
