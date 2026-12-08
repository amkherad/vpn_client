// Package systemproxy changes the current user's desktop HTTP proxy and keeps
// enough state to restore the settings that were present before this process.
package systemproxy

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

var ErrUnsupported = errors.New("system proxy configuration is not supported on this platform")

type Controller interface {
	Set(host string, port uint16) error
	Restore() error
}

func validate(host string, port uint16) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" || port == 0 || strings.ContainsAny(host, " \t\r\n") {
		return "", errors.New("system proxy requires a valid host and port")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, fmt.Sprint(port)), nil
}

func splitAddress(address string) (string, string, error) {
	host, port, err := net.SplitHostPort(address)
	return host, port, err
}
