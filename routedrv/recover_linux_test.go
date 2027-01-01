package routedrv

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
	"github.com/djylb/tunx/internal/testkit"
)

func TestRecoverWithinInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		cfg := tunx.RouteConfig{Table: 110, BlockTable: 111, PriorityBase: 1000, Mark: tunx.Mark{Value: 1, Mask: 1}}
		release, _, err := Claim(cfg)
		if err != nil {
			return err
		}
		if _, err = RecoverWithin(cfg, tunx.TableRange{}); !errors.Is(err, fs.ErrExist) {
			return errors.New("recovered a policy in use")
		}
		release()
		_, err = RecoverWithin(cfg, tunx.TableRange{})
		return err
	})
}

// The block of an earlier run stays until the guard of the next claim opens.
func TestKeptBlockInNetns(t *testing.T) {
	testkit.InNetns(t, func() error {
		cfg := tunx.RouteConfig{Table: 110, BlockTable: 111, PriorityBase: 1000, Mark: tunx.Mark{Value: 1, Mask: 1}}
		// An owner that ended without closing its guard.
		crash := func() error {
			left := rtnl.NewRules(cfg)
			err := left.Hold()
			left.Leave()
			return err
		}
		blocks := func(step string, want bool) error {
			if got, err := rtnl.Blocks(cfg); err != nil || got != want {
				return fmt.Errorf("%s: blocks %t, %w", step, got, err)
			}
			return nil
		}
		open, err := Guard(cfg)
		if err != nil {
			return err
		}
		for _, block := range []bool{true, false} {
			if err = crash(); err != nil {
				return err
			}
			if _, err = RecoverFailOpen(cfg); err != nil {
				return err
			}
			if err = blocks("after the crash", true); err != nil {
				return err
			}
			if kept, e := BlockKept(cfg); e != nil || !kept {
				return fmt.Errorf("kept %t, %w", kept, e)
			}
			for range 2 { // the first of them ends before it opens its guard
				release, _, e := ClaimKeepingBlock(cfg)
				if e != nil {
					return e
				}
				if _, e = RecoverFailOpen(cfg); !errors.Is(e, fs.ErrExist) {
					return errors.New("recovered a policy in use")
				}
				release()
				if e = blocks("claimed and released", true); e != nil {
					return e
				}
			}
			release, _, err := ClaimKeepingBlock(cfg)
			if err != nil {
				return err
			}
			g, err := open(block)
			if err == nil {
				err = errors.Join(blocks("guard", block), g.Close(), blocks("closed", false))
			}
			release()
			if err != nil {
				return err
			}
		}
		if err = crash(); err != nil {
			return err
		}
		swept, err := Recover(cfg)
		if err == nil && swept.Rules == 0 {
			err = errors.New("nothing recovered")
		}
		if kept, e := BlockKept(cfg); e != nil || kept {
			err = errors.Join(err, e, fmt.Errorf("kept %t after the recovery", kept))
		}
		return errors.Join(err, blocks("recovered", false))
	})
}
