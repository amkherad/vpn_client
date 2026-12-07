//go:build windows

package sshoutbound

import (
	"net"
	"os"
	"strings"

	"github.com/Microsoft/go-winio"
)

func dialAgent() (net.Conn, error) {
	pipe := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if pipe == "" {
		pipe = `\\.\pipe\openssh-ssh-agent`
	}
	conn, err := winio.DialPipe(pipe, nil)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
