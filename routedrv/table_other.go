//go:build !linux

package routedrv

import (
	"fmt"

	"github.com/djylb/tunx"
)

func tableRouter(_ tunx.RouteConfig) (tunx.TableRouterFunc, error) {
	return nil, fmt.Errorf("tunx: owner routing tables need Linux: %w", tunx.ErrNoDriver)
}
