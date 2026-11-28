package linkbinding

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestSnapshotValidation(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.1")
	for _, s := range []Snapshot{
		{Addresses: []netip.Prefix{v4, v4}},
		{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.255/24")}},
		{Addresses: []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.7/120")}},
		{Addresses: []netip.Prefix{{}}},
		{Gateways: []netip.Addr{server}},
		{Addresses: []netip.Prefix{v4}, Gateways: []netip.Addr{server, server}},
		{Addresses: []netip.Prefix{v4}, Gateways: []netip.Addr{v4.Addr()}},
		{Addresses: []netip.Prefix{v4}, Gateways: []netip.Addr{netip.MustParseAddr("198.51.100.1")}},
		{Addresses: []netip.Prefix{v6}, Gateways: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}},
		{DNS: []netip.Addr{netip.IPv4Unspecified()}},
		{Addresses: []netip.Prefix{v4}, Server: v4.Addr()},
		{Addresses: []netip.Prefix{v4}, Expires4: at(100)},
		{Addresses: []netip.Prefix{v4}, Server: server, Expires4: time.Unix(-5, 0)},
		{Valid6: at(10)}, {Preferred6: at(1)},
		{Addresses: []netip.Prefix{v6}, Preferred6: at(11), Valid6: at(10)},
		{Addresses: []netip.Prefix{v6}, Valid6: at(10)},
		{Addresses: []netip.Prefix{v6}, Preferred6: at(maxSeconds + 1), Valid6: at(maxSeconds + 1)},
	} {
		if _, err := Compose(s); !errors.Is(err, ErrInvalid) {
			t.Fatal(s, err)
		}
	}
}

func TestComposeParts(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.254")
	static := Snapshot{DNS: []netip.Addr{netip.MustParseAddr("2001:db8::53")}}
	slaac := Snapshot{Addresses: []netip.Prefix{v6}, Gateways: []netip.Addr{netip.MustParseAddr("fe80::1")}, Preferred6: at(115), Valid6: at(120)}
	dhcp := Snapshot{Addresses: []netip.Prefix{v4}, Gateways: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Server: server, Expires4: at(110)}
	s, err := Compose(static, slaac, dhcp)
	if err != nil || !slices.Equal(s.Addresses, []netip.Prefix{v6, v4}) || !slices.Equal(s.Gateways, append(slaac.Gateways, dhcp.Gateways...)) ||
		!s.Expires4.Equal(at(110)) || !s.Valid6.Equal(at(120)) || s.Server != server || len(s.DNS) != 1 {
		t.Fatal(s, err)
	}
	for _, overlap := range [][]Snapshot{
		{{Addresses: []netip.Prefix{v4}}, dhcp},
		{slaac, {Addresses: []netip.Prefix{netip.MustParsePrefix("fd01::7/64")}}},
		{dhcp, {Expires4: at(1)}},
		{{Addresses: []netip.Prefix{v4}, DNS: static.DNS}, {Addresses: []netip.Prefix{v4}}},
	} {
		if _, err = Compose(overlap...); !errors.Is(err, ErrInvalid) {
			t.Fatal(overlap, err)
		}
	}
	if s, err = Compose(); err != nil || len(s.Addresses) != 0 {
		t.Fatal(s, err)
	}
	frac := slaac
	frac.Preferred6, frac.Valid6 = at(115).Add(time.Second/2), at(120).Add(time.Second-1)
	if s, err = Compose(frac); err != nil || s.Preferred6 != at(115) || s.Valid6 != at(120) {
		t.Fatal(s, err)
	}
}

func TestFamily(t *testing.T) {
	if FamilyOf(v4.Addr()) != IPv4 || FamilyOf(v6.Addr()) != IPv6 || FamilyOf(netip.Addr{}) != 0 {
		t.Fatal("family")
	}
	if IPv4.String() != "IPv4" || IPv6.String() != "IPv6" || Family(0).String() != "invalid" {
		t.Fatal("family names")
	}
}

func TestMessageCodec(t *testing.T) {
	b, err := Message{Version: 0x0102030405060708}.MarshalBinary()
	if err != nil || !bytes.Equal(b, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatal(b, err)
	}
	var m Message
	if err = m.UnmarshalBinary(b); err != nil || m.Version != 0x0102030405060708 || m.Offer != nil {
		t.Fatal(m, err)
	}
	offer := Snapshot{
		Addresses: []netip.Prefix{v6, v4}, Gateways: []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.1")},
		DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Server: netip.MustParseAddr("192.0.2.254"),
		Expires4: at(110), Preferred6: at(115), Valid6: at(120),
	}
	b, err = Message{Version: 7, Offer: &offer}.AppendBinary([]byte{9})
	if err != nil || b[0] != 9 || b[1] != OfferKind {
		t.Fatal(b, err)
	}
	if err = m.UnmarshalBinary(b[1:]); err != nil || m.Version != 7 || m.Offer == nil || !m.Offer.equal(offer) {
		t.Fatal(m, err)
	}
	empty := Snapshot{}
	b, _ = Message{Version: 8, Offer: &empty}.MarshalBinary()
	if err = m.UnmarshalBinary(b); err != nil || m.Offer == nil || len(m.Offer.Addresses) != 0 {
		t.Fatal(m, err)
	}
	// Sub-second deadlines round down.
	frac := Snapshot{Addresses: []netip.Prefix{v6}, Preferred6: at(5).Add(time.Second / 2), Valid6: at(9).Add(time.Second / 2)}
	b, _ = Message{Version: 9, Offer: &frac}.MarshalBinary()
	if err = m.UnmarshalBinary(b); err != nil || !m.Offer.Valid6.Equal(at(9)) || !m.Offer.Preferred6.Equal(at(5)) {
		t.Fatal(m, err)
	}
	bad := Snapshot{Addresses: []netip.Prefix{v4, v4}}
	for _, invalid := range []Message{{}, {Version: maxVersion + 1}, {Version: 1, Offer: &bad}} {
		if _, err = invalid.MarshalBinary(); !errors.Is(err, ErrInvalid) {
			t.Fatal(invalid, err)
		}
	}
	good, _ := Message{Version: 7, Offer: &offer}.MarshalBinary()
	receipt := []byte{0, 0, 0, 0, 0, 0, 0, 0, 1}
	malformed := [][]byte{nil, receipt[:8], append(slices.Clone(receipt), 0), {0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0, 0x40, 0, 0, 0, 0, 0, 0, 0}, append([]byte{2}, receipt[1:]...), good[:len(good)-1], append(slices.Clone(good), 0),
		binary.AppendVarint(append([]byte{OfferKind}, receipt[1:]...), maxSeconds+1)}
	for i := 1; i < len(good); i++ {
		malformed = append(malformed, good[:i])
	}
	before := m
	for _, data := range malformed {
		if err = m.UnmarshalBinary(data); !errors.Is(err, ErrInvalid) {
			t.Fatal(data, err)
		}
	}
	if m.Version != before.Version || m.Offer != before.Offer {
		t.Fatal("failed decode changed the message")
	}
}

func FuzzMessage(f *testing.F) {
	offer := Snapshot{Addresses: []netip.Prefix{v4}, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	seed, _ := Message{Version: 3, Offer: &offer}.MarshalBinary()
	f.Add(seed)
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		var m Message
		if m.UnmarshalBinary(data) != nil {
			return
		}
		out, err := m.MarshalBinary()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatal(data, out, err)
		}
		if s := m.Offer; s != nil && !s.Valid6.IsZero() && s.Preferred6.Unix() > s.Valid6.Unix() {
			t.Fatal("preferred lifetime outlives the address", s.Preferred6, s.Valid6)
		}
	})
}
