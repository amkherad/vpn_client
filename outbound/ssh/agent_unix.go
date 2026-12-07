//go:build !windows

package sshoutbound

import (
	"errors"
	"net"
	"os"
	"strings"
)

func dialAgent() (net.Conn, error) {
	socket := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if socket == "" {
		return nil, errors.New("SSH agent is unavailable: SSH_AUTH_SOCK is not set")
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, errors.New("connect to SSH agent: " + err.Error())
	}
	return conn, nil
}
