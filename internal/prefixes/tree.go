package prefixes

import "net/netip"

// Tree holds prefix boundaries for one address family. Walk only branches
// containing a policy boundary to emit the remaining CIDRs.
type Tree struct {
	Child             [2]*Tree
	Via, Throw, Local bool
}

// At returns the node for p, creating the path as necessary.
func (b *Tree) At(p netip.Prefix) *Tree {
	addr := p.Addr().AsSlice()
	node := b
	for i := range p.Bits() {
		bit := addr[i/8] >> (7 - i%8) & 1
		if node.Child[bit] == nil {
			node.Child[bit] = new(Tree)
		}
		node = node.Child[bit]
	}
	return node
}

func children(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(a, bits+1)
}

// Emit appends the included networks under p, splitting the default route.
func (b *Tree) Emit(p netip.Prefix, via bool, out *[]netip.Prefix) {
	if b != nil {
		if b.Local {
			return
		}
		via = (via || b.Via) && !b.Throw
		if b.Child[0] != nil || b.Child[1] != nil {
			l, r := children(p)
			b.Child[0].Emit(l, via, out)
			b.Child[1].Emit(r, via, out)
			return
		}
	}
	if via {
		if p.Bits() == 0 {
			l, r := children(p)
			*out = append(*out, l, r)
		} else {
			*out = append(*out, p)
		}
	}
}

// Except appends the parts of p outside Local subtrees.
func (b *Tree) Except(p netip.Prefix, out *[]netip.Prefix) {
	addr := p.Addr().AsSlice()
	node := b
	for i := range p.Bits() {
		if node == nil {
			break
		}
		if node.Local {
			return
		}
		node = node.Child[addr[i/8]>>(7-i%8)&1]
	}
	node.Emit(p, true, out)
}
