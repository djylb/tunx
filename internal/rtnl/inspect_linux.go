//go:build linux

package rtnl

import (
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/ifplan"
)

func (o ifOps) Inspect() (ifplan.Observed, error) {
	fd := o.fd

	addrs, err := inspectAddrs(fd, o.index)
	if err != nil {
		return ifplan.Observed{}, err
	}
	s := ifplan.Observed{Addresses: addrs, Routes: map[tunx.Route]bool{}}
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		rs, err := dumpRoutes(fd, fam)
		if err != nil {
			return ifplan.Observed{}, err
		}
		for _, e := range rs {
			if e.table == unix.RT_TABLE_MAIN && e.oif == o.index && e.typ == unix.RTN_UNICAST && e.protocol == unix.RTPROT_STATIC && !e.gateway.IsValid() {
				s.Routes[tunx.Route{Dst: e.dst, Src: e.src}] = true
			}
		}
	}
	return s, nil
}

func inspectAddrs(fd, index int) (map[netip.Prefix]bool, error) {
	out := map[netip.Prefix]bool{}
	err := walkDump(fd, unix.RTM_GETADDR, unix.RTM_NEWADDR, unix.AF_UNSPEC, 3, func(b []byte) {
		if p, ready := addressState(b, index); p.IsValid() {
			out[p] = ready
		}
	})
	return out, err
}

func addressState(b []byte, index int) (netip.Prefix, bool) {
	if len(b) < unix.SizeofIfAddrmsg || int(ne.Uint32(b[4:8])) != index {
		return netip.Prefix{}, false
	}
	var ip, local netip.Addr
	flags := uint32(b[2])
	preferred := true
	for a := b[unix.SizeofIfAddrmsg:]; len(a) >= 4; {
		n := int(ne.Uint16(a))
		if n < 4 || n > len(a) {
			return netip.Prefix{}, false
		}
		v := a[4:n]
		switch ne.Uint16(a[2:]) {
		case unix.IFA_LOCAL:
			local, _ = netip.AddrFromSlice(v)
		case unix.IFA_ADDRESS:
			ip, _ = netip.AddrFromSlice(v)
		case unix.IFA_FLAGS:
			if len(v) >= 4 {
				flags = ne.Uint32(v)
			}
		case unix.IFA_CACHEINFO:
			if len(v) >= 8 {
				preferred = ne.Uint32(v) != 0 && ne.Uint32(v[4:]) != 0
			}
		}
		a = a[min((n+3)&^3, len(a)):]
	}
	if local.IsValid() {
		ip = local
	}
	return netip.PrefixFrom(ip, int(b[1])), preferred && flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED|unix.IFA_F_OPTIMISTIC) == 0
}
