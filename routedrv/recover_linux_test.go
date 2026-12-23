package routedrv

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/djylb/tunx"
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
