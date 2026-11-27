//go:build linux

package rtnl

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/djylb/tunx/internal/testkit"
)

// Extra selectors must never be discarded when determining ownership.
func TestRuleSelectors(t *testing.T) {
	h := make([]byte, sizeofRuleHdr)
	h[0], h[7] = unix.AF_INET, unix.FR_ACT_TO_TBL
	b := attrU32(h, unix.FRA_PRIORITY, testBase+prioDNS)
	b = attrU32(b, unix.FRA_TABLE, 104)
	b = attr(b, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
	b = attr(b, unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})
	b = attr(b, unix.FRA_DPORT_RANGE, ne.AppendUint16(ne.AppendUint16(nil, dnsPort), dnsPort))
	want := dnsRules(testConfig(104, 105, 1, 1))[1]
	if got, ok := parseRule(b); !ok || got != want {
		t.Fatalf("got %+v %v, want %+v", got, ok, want)
	}
	for _, extra := range [][]byte{attrU32(nil, unix.FRA_FWMASK, 1), attr(nil, unix.FRA_IIFNAME, []byte("lo")), attrU32(nil, unix.FRA_SUPPRESS_PREFIXLEN, 0), attr(nil, unix.FRA_DPORT_RANGE, []byte{0, 0, 0, 0}), {1, 0, 0, 0}} {
		if got, ok := parseRule(append(b, extra...)); ok && got == want {
			t.Fatalf("accepted extra selector %x", extra)
		}
	}
}

func TestSweepAmbiguousDeleteInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		c := testConfig(150, 151, 0, 0xff)
		k := dnsRules(c)[1]
		foreign := k
		foreign.mark, foreign.mask = 1, 0xff
		// The kernel searches in insertion order. Deleting the later DNS rule
		// with its absent mark would match the earlier marked DNS rule instead.
		for _, r := range []ruleKey{foreign, k} {
			if err := r.request(0, unix.RTM_NEWRULE); err != nil {
				return err
			}
		}
		n, _, err := Sweep(c)
		if err == nil || n != 0 {
			return fmt.Errorf("ambiguous sweep removed %d, error %w", n, nonNil(err))
		}
		have, err := policyRulesForTest(unix.AF_INET)
		if err != nil {
			return err
		}
		if !have[k] || !have[foreign] {
			return errors.New("ambiguous deletion changed rules")
		}
		return nil
	})
}
