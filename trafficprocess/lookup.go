// Package trafficprocess resolves the local process that owns a TCP client
// connection to one of the application's inbound listeners.
package trafficprocess

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

type Info struct {
	PID  int32  `json:"pid"`
	Name string `json:"name"`
}

// Lookup finds a client socket whose local endpoint matches source and whose
// remote endpoint matches the inbound listener represented by local.
func Lookup(ctx context.Context, source, local string) (Info, error) {
	if ctx == nil {
		return Info{}, errors.New("process lookup context is required")
	}
	sourceIP, sourcePort, err := splitEndpoint(source)
	if err != nil {
		return Info{}, err
	}
	localIP, localPort, err := splitEndpoint(local)
	if err != nil {
		return Info{}, err
	}
	connections, err := gnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return Info{}, err
	}
	for _, connection := range connections {
		if err := ctx.Err(); err != nil {
			return Info{}, err
		}
		if connection.Pid <= 0 || connection.Laddr.Port != sourcePort || !sameIP(connection.Laddr.IP, sourceIP) || connection.Raddr.Port != localPort {
			continue
		}
		// A wildcard listener address has no concrete address to compare. For
		// specific listeners, require the client socket to target that address.
		if !isWildcard(localIP) && !sameIP(connection.Raddr.IP, localIP) {
			continue
		}
		proc, err := process.NewProcess(connection.Pid)
		if err != nil {
			return Info{PID: connection.Pid}, err
		}
		name, err := proc.Name()
		if err != nil {
			return Info{PID: connection.Pid}, err
		}
		return Info{PID: connection.Pid, Name: name}, nil
	}
	return Info{}, nil
}

func splitEndpoint(endpoint string) (string, uint32, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return "", 0, err
	}
	return normalizeIP(host), uint32(port), nil
}

func normalizeIP(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return strings.ToLower(host)
}

func sameIP(left, right string) bool {
	return normalizeIP(left) == normalizeIP(right)
}

func isWildcard(ip string) bool {
	return ip == "" || ip == "0.0.0.0" || ip == "::"
}
