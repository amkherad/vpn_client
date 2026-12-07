//go:build !linux

package tun

import "errors"

func newLinuxDevice(Config) (Device, ConfigureFunc, error) {
	return nil, nil, errors.New("TUN inbound is currently supported on Linux only")
}
