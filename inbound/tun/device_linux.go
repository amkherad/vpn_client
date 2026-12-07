//go:build linux

package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/songgao/water"
)

type linuxDevice struct{ *water.Interface }

func newLinuxDevice(cfg Config) (Device, ConfigureFunc, error) {
	dev, err := water.New(water.Config{DeviceType: water.TUN, PlatformSpecificParams: water.PlatformSpecificParams{Name: cfg.Name}})
	if err != nil {
		return nil, nil, fmt.Errorf("create Linux TUN device: %w", err)
	}
	return &linuxDevice{Interface: dev}, configureLinux, nil
}

func configureLinux(ctx context.Context, cfg Config, name string) (func() error, error) {
	if name == "" {
		return nil, errors.New("kernel did not assign a TUN interface name")
	}
	var undo []func() error
	cleanup := func() error {
		var errs []error
		for n := len(undo) - 1; n >= 0; n-- {
			if err := undo[n](); err != nil {
				errs = append(errs, err)
			}
		}
		undo = nil
		return errors.Join(errs...)
	}
	run := func(args ...string) error { return runIP(ctx, args...) }
	for _, raw := range cfg.ExcludedEndpoints {
		addr, _ := netip.ParseAddr(raw)
		family := "-4"
		bits := 32
		if addr.Is6() {
			family = "-6"
			bits = 128
		}
		lookup, err := outputIP(ctx, family, "route", "get", addr.String())
		if err != nil {
			_ = cleanup()
			return nil, fmt.Errorf("find original route for excluded endpoint %s: %w", addr, err)
		}
		fields := strings.Fields(lookup)
		dev, via := "", ""
		for n := 0; n < len(fields)-1; n++ {
			if fields[n] == "dev" {
				dev = fields[n+1]
			}
			if fields[n] == "via" {
				via = fields[n+1]
			}
		}
		if dev == "" || dev == name {
			_ = cleanup()
			return nil, fmt.Errorf("cannot establish a route-loop bypass for endpoint %s", addr)
		}
		prefix := fmt.Sprintf("%s/%d", addr, bits)
		args := []string{family, "route", "add", prefix}
		if via != "" {
			args = append(args, "via", via)
		}
		args = append(args, "dev", dev)
		if err := run(args...); err != nil {
			_ = cleanup()
			return nil, fmt.Errorf("add TUN bypass route for %s: %w", addr, err)
		}
		deleteArgs := append([]string{}, args...)
		deleteArgs[2] = "del"
		undo = append(undo, func() error { return runIP(context.Background(), deleteArgs...) })
	}
	if err := run("link", "set", "dev", name, "mtu", fmt.Sprint(cfg.MTU)); err != nil {
		_ = cleanup()
		return nil, err
	}
	for _, prefix := range cfg.Addresses {
		addr, _ := netip.ParsePrefix(prefix)
		family := "-4"
		if addr.Addr().Is6() {
			family = "-6"
		}
		if err := run(family, "address", "add", prefix, "dev", name); err != nil {
			_ = cleanup()
			return nil, fmt.Errorf("assign TUN address %s: %w", prefix, err)
		}
		p := prefix
		f := family
		undo = append(undo, func() error { return runIP(context.Background(), f, "address", "del", p, "dev", name) })
	}
	if err := run("link", "set", "dev", name, "up"); err != nil {
		_ = cleanup()
		return nil, err
	}
	for _, route := range cfg.Routes {
		prefix, _ := netip.ParsePrefix(route)
		family := "-4"
		if prefix.Addr().Is6() {
			family = "-6"
		}
		args := []string{family, "route", "add", route, "dev", name}
		if err := run(args...); err != nil {
			_ = cleanup()
			return nil, fmt.Errorf("add TUN route %s: %w", route, err)
		}
		del := append([]string{}, args...)
		del[2] = "del"
		undo = append(undo, func() error { return runIP(context.Background(), del...) })
	}
	return func() error {
		err := cleanup()
		linkErr := runIP(context.Background(), "link", "delete", "dev", name)
		return errors.Join(err, linkErr)
	}, nil
}

func runIP(ctx context.Context, args ...string) error { _, err := outputIP(ctx, args...); return err }
func outputIP(ctx context.Context, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "ip", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
