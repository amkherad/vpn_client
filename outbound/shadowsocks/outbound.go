// Package shadowsocks implements the Shadowsocks AEAD stream client.
package shadowsocks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/core"
	"vpn_client/routing"
)

type Config struct {
	ID       string
	Host     string
	Port     uint16
	Method   string
	Password string
}

type Status struct {
	ID        string `json:"id"`
	Connected bool   `json:"connected"`
	Endpoint  string `json:"endpoint"`
	Method    string `json:"method"`
}

type Outbound struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.Mutex
	cipher  core.Cipher
	started bool
	closed  bool
	conns   map[*trackedConn]struct{}
}

func New(config Config, logger *slog.Logger) (*Outbound, error) {
	config.ID = strings.TrimSpace(config.ID)
	config.Host = strings.TrimSpace(config.Host)
	config.Method = strings.TrimSpace(config.Method)
	if config.ID == "" {
		return nil, errors.New("Shadowsocks outbound ID is required")
	}
	if config.Host == "" || config.Port == 0 {
		return nil, errors.New("Shadowsocks server host and port are required")
	}
	if strings.ContainsAny(config.Host, " \t\r\n") {
		return nil, errors.New("Shadowsocks server host must not contain whitespace")
	}
	if config.Password == "" {
		return nil, errors.New("Shadowsocks password is required")
	}
	if config.Method == "" {
		config.Method = "chacha20-ietf-poly1305"
	}
	if logger == nil {
		logger = slog.Default()
	}
	cipher, err := core.PickCipher(config.Method, nil, config.Password)
	if err != nil {
		return nil, fmt.Errorf("unsupported Shadowsocks cipher %q: %w", config.Method, err)
	}
	return &Outbound{cfg: config, logger: logger.With("component", "shadowsocks_outbound"), cipher: cipher, conns: make(map[*trackedConn]struct{})}, nil
}

func (o *Outbound) ID() string { return o.cfg.ID }

func (o *Outbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("Shadowsocks start context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("Shadowsocks outbound is closed")
	}
	o.started = true
	o.logger.Info("Shadowsocks outbound started", "outbound_id", o.cfg.ID, "endpoint", net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))), "method", o.cfg.Method)
	return nil
}

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("Shadowsocks dial context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(request.Destination.Network, "tcp") {
		return nil, fmt.Errorf("Shadowsocks stream outbound only supports TCP, got %q", request.Destination.Network)
	}
	host := strings.TrimSpace(request.Destination.Host)
	if host == "" || request.Destination.Port == 0 {
		return nil, errors.New("Shadowsocks destination host and port are required")
	}
	o.mu.Lock()
	if o.closed || !o.started {
		o.mu.Unlock()
		return nil, errors.New("Shadowsocks outbound is not running")
	}
	cipher := o.cipher
	o.mu.Unlock()

	server := net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port)))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("connect to Shadowsocks server %s: %w", server, err)
	}
	stopHandshakeCancellation := context.AfterFunc(ctx, func() { _ = raw.Close() })
	wrapped := cipher.StreamConn(raw)
	if err := setContextDeadline(ctx, wrapped); err != nil {
		stopHandshakeCancellation()
		_ = raw.Close()
		return nil, err
	}
	if err := writeDestination(wrapped, host, request.Destination.Port); err != nil {
		stopHandshakeCancellation()
		_ = raw.Close()
		return nil, fmt.Errorf("write Shadowsocks destination: %w", err)
	}
	if err := wrapped.SetDeadline(noDeadline); err != nil {
		stopHandshakeCancellation()
		_ = raw.Close()
		return nil, fmt.Errorf("clear Shadowsocks handshake deadline: %w", err)
	}

	var tracked *trackedConn
	tracked = &trackedConn{Conn: wrapped, done: make(chan struct{}), onClose: func() {
		stopHandshakeCancellation()
		o.mu.Lock()
		delete(o.conns, tracked)
		o.mu.Unlock()
	}}
	if err := ctx.Err(); err != nil {
		stopHandshakeCancellation()
		_ = raw.Close()
		return nil, err
	}
	o.mu.Lock()
	if o.closed || !o.started {
		o.mu.Unlock()
		_ = raw.Close()
		return nil, errors.New("Shadowsocks outbound stopped while opening a connection")
	}
	o.conns[tracked] = struct{}{}
	o.mu.Unlock()
	go func() {
		select {
		case <-ctx.Done():
			_ = tracked.Close()
		case <-tracked.done:
		}
	}()
	return tracked, nil
}

var noDeadline = time.Time{}

func setContextDeadline(ctx context.Context, conn net.Conn) error {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set Shadowsocks handshake deadline: %w", err)
		}
	}
	return nil
}

func writeDestination(writer io.Writer, host string, port uint16) error {
	var address []byte
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if ip.Is4() {
			bytes := ip.As4()
			address = append([]byte{1}, bytes[:]...)
		} else {
			bytes := ip.As16()
			address = append([]byte{4}, bytes[:]...)
		}
	} else {
		if len(host) == 0 || len([]byte(host)) > 255 {
			return errors.New("destination domain must contain 1 to 255 bytes")
		}
		address = append([]byte{3, byte(len([]byte(host)))}, []byte(host)...)
	}
	address = binary.BigEndian.AppendUint16(address, port)
	for len(address) > 0 {
		written, err := writer.Write(address)
		if written > 0 {
			address = address[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (o *Outbound) Status() Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	return Status{ID: o.cfg.ID, Connected: o.started && !o.closed, Endpoint: net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))), Method: o.cfg.Method}
}

func (o *Outbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	connections := make([]*trackedConn, 0, len(o.conns))
	for conn := range o.conns {
		connections = append(connections, conn)
	}
	o.mu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
	o.logger.Info("Shadowsocks outbound stopped", "outbound_id", o.cfg.ID)
	return nil
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	done    chan struct{}
	onClose func()
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		close(c.done)
		c.onClose()
	})
	return err
}

var _ routing.StreamOutbound = (*Outbound)(nil)
