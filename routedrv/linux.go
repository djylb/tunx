//go:build linux

package routedrv

import (
	"github.com/djylb/tunx"
	"github.com/djylb/tunx/internal/rtnl"
)

func router(c tunx.RouteConfig) (tunx.RouterFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	shared := rtnl.NewRules()
	return func(name string) (tunx.Router, error) {
		r, err := rtnl.OpenRouter(name, c, shared)
		if err != nil {
			return nil, err
		}
		return r, nil
	}, nil
}

func supported() (bool, string) { return true, "" }

func guard(c tunx.RouteConfig) (tunx.GuardFunc, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return func(block bool) (tunx.Guard, error) {
		g, err := rtnl.OpenGuard(c, block)
		if err != nil {
			return nil, err
		}
		return g, nil
	}, nil
}

func claim(c tunx.RouteConfig) (func(), Swept, error) {
	if err := c.Validate(); err != nil {
		return nil, Swept{}, err
	}
	release, err := rtnl.Claim(c)
	if err != nil {
		return nil, Swept{}, err
	}
	rules, routes, err := rtnl.Sweep(c)
	if err != nil {
		release()
		return nil, Swept{Rules: rules, Routes: routes}, err
	}
	return release, Swept{Rules: rules, Routes: routes}, nil
}
