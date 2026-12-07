// Package tun contains a Layer-3 packet inbound. Platform device creation and
// interface configuration are isolated behind the Linux implementation.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"vpn_client/routing/packet"
)

const DefaultMTU = 1420

type Config struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	MTU               int      `json:"mtu"`
	Addresses         []string `json:"addresses"`
	Routes            []string `json:"routes"`
	ExcludedEndpoints []string `json:"excludedEndpoints"`
}

type Device interface {
	io.ReadWriteCloser
	Name() string
}
type ConfigureFunc func(context.Context, Config, string) (func() error, error)

type Inbound struct {
	cfg             Config
	device          Device
	configure       ConfigureFunc
	logger          *slog.Logger
	mu              sync.Mutex
	writeMu         sync.Mutex
	started, closed bool
	cancel          context.CancelFunc
	done            chan struct{}
	closeDone       chan struct{}
	closeErr        error
	cleanup         func() error
}

func New(config Config, logger *slog.Logger) (*Inbound, error) {
	if err := normalizeAndValidate(&config); err != nil {
		return nil, err
	}
	device, configure, err := newLinuxDevice(config)
	if err != nil {
		return nil, err
	}
	return NewWithDevice(config, device, configure, logger)
}

// NewWithDevice allows lifecycle and packet behavior to be exercised without
// requiring CAP_NET_ADMIN or changing the host routing table.
func NewWithDevice(config Config, device Device, configure ConfigureFunc, logger *slog.Logger) (*Inbound, error) {
	if err := normalizeAndValidate(&config); err != nil {
		return nil, err
	}
	if device == nil {
		return nil, errors.New("TUN device is required")
	}
	if configure == nil {
		return nil, errors.New("TUN interface configurator is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Inbound{cfg: config, device: device, configure: configure, logger: logger.With("component", "tun_inbound"), done: make(chan struct{}), closeDone: make(chan struct{})}, nil
}

func normalizeAndValidate(config *Config) error {
	config.ID = strings.TrimSpace(config.ID)
	config.Name = strings.TrimSpace(config.Name)
	if config.ID == "" {
		return errors.New("TUN inbound ID is required")
	}
	if config.Name != "" && !validInterfaceName(config.Name) {
		return errors.New("TUN interface name is invalid")
	}
	if config.MTU == 0 {
		config.MTU = DefaultMTU
	}
	if config.MTU < 576 || config.MTU > 65535 {
		return errors.New("TUN MTU must be between 576 and 65535")
	}
	for _, raw := range append(append([]string{}, config.Addresses...), config.Routes...) {
		if _, err := netip.ParsePrefix(raw); err != nil {
			return fmt.Errorf("invalid TUN prefix %q: %w", raw, err)
		}
	}
	for _, raw := range config.ExcludedEndpoints {
		if _, err := netip.ParseAddr(raw); err != nil {
			return fmt.Errorf("invalid excluded endpoint %q: %w", raw, err)
		}
	}
	for _, raw := range config.Routes {
		prefix, _ := netip.ParsePrefix(raw)
		if prefix.Bits() != 0 {
			continue
		}
		familyExcluded := false
		for _, endpoint := range config.ExcludedEndpoints {
			addr, _ := netip.ParseAddr(endpoint)
			if addr.Is6() == prefix.Addr().Is6() {
				familyExcluded = true
				break
			}
		}
		if !familyExcluded {
			family := "IPv4"
			if prefix.Addr().Is6() {
				family = "IPv6"
			}
			return fmt.Errorf("default %s TUN route requires an excluded transport endpoint in the same address family", family)
		}
	}
	return nil
}

func (i *Inbound) ID() string { return i.cfg.ID }
func (i *Inbound) Start(ctx context.Context, handler packet.Handler) error {
	if ctx == nil || handler == nil {
		return errors.New("TUN start context and packet handler are required")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return errors.New("TUN inbound is closed")
	}
	if i.started {
		return nil
	}
	cleanup, err := i.configure(ctx, i.cfg, i.device.Name())
	if err != nil {
		i.closed = true
		i.closeErr = i.device.Close()
		close(i.closeDone)
		return fmt.Errorf("configure TUN interface: %w", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	i.cancel = cancel
	i.cleanup = cleanup
	i.started = true
	go func() {
		select {
		case <-ctx.Done():
			_ = i.Close()
		case <-runCtx.Done():
		}
	}()
	go i.readLoop(runCtx, handler)
	i.logger.Info("TUN interface started", "interface", i.device.Name(), "mtu", i.cfg.MTU)
	return nil
}

func (i *Inbound) readLoop(ctx context.Context, handler packet.Handler) {
	defer close(i.done)
	buf := make([]byte, 65535)
	for {
		n, err := i.device.Read(buf)
		if err != nil {
			if ctx.Err() == nil {
				i.logger.Warn("TUN packet read stopped", "error", err)
			}
			return
		}
		if n == 0 {
			continue
		}
		packetCopy := append([]byte(nil), buf[:n]...)
		handler(ctx, packetCopy)
	}
}
func (i *Inbound) WritePacket(ctx context.Context, data []byte) error {
	if ctx == nil {
		return errors.New("packet write context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) < 20 || len(data) > 65535 {
		return errors.New("invalid IP packet size")
	}
	i.writeMu.Lock()
	defer i.writeMu.Unlock()
	i.mu.Lock()
	closed := i.closed
	i.mu.Unlock()
	if closed {
		return errors.New("TUN inbound is closed")
	}
	n, err := i.device.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func (i *Inbound) Close() error {
	i.mu.Lock()
	if i.closed {
		done := i.closeDone
		i.mu.Unlock()
		<-done
		i.mu.Lock()
		err := i.closeErr
		i.mu.Unlock()
		return err
	}
	i.closed = true
	cancel := i.cancel
	started := i.started
	cleanup := i.cleanup
	i.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var cleanupErr error
	if cleanup != nil {
		cleanupErr = cleanup()
	}
	closeErr := i.device.Close()
	if started {
		<-i.done
	}
	err := errors.Join(closeErr, cleanupErr)
	i.mu.Lock()
	i.closeErr = err
	close(i.closeDone)
	i.mu.Unlock()
	i.logger.Info("TUN interface stopped", "interface", i.device.Name())
	return err
}

func validInterfaceName(name string) bool {
	if len(name) > 15 || name == "" {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
