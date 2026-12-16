// Package wireguard implements a userspace WireGuard stream outbound.
// TCP connections are created inside WireGuard's userspace network stack, so
// the application does not need to install a TUN driver or modify host routes.
package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"vpn_client/routing"
	"vpn_client/routing/packet"
)

const DefaultMTU = 1420

type Config struct {
	ID                  string
	PrivateKey          string
	PeerPublicKey       string
	PresharedKey        string
	Endpoint            string
	Addresses           []string
	DNS                 []string
	AllowedIPs          []string
	MTU                 int
	PersistentKeepalive int
}

type Status struct {
	ID        string `json:"id"`
	Connected bool   `json:"connected"`
	Endpoint  string `json:"endpoint"`
}

type Outbound struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.RWMutex
	device  *device.Device
	net     *netstack.Net
	mux     *muxDevice
	started bool
	closed  bool
}

func New(config Config, logger *slog.Logger) (*Outbound, error) {
	if logger == nil {
		logger = slog.Default()
	}
	config.ID = strings.TrimSpace(config.ID)
	config.Endpoint = strings.TrimSpace(config.Endpoint)
	if config.ID == "" {
		return nil, errors.New("WireGuard outbound ID is required")
	}
	if _, err := keyHex(config.PrivateKey, "private key"); err != nil {
		return nil, err
	}
	if _, err := keyHex(config.PeerPublicKey, "peer public key"); err != nil {
		return nil, err
	}
	if config.PresharedKey != "" {
		if _, err := keyHex(config.PresharedKey, "preshared key"); err != nil {
			return nil, err
		}
	}
	endpointHost, endpointPort, err := net.SplitHostPort(config.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard endpoint %q: expected host:port: %w", config.Endpoint, err)
	}
	port, err := strconv.ParseUint(endpointPort, 10, 16)
	if strings.TrimSpace(endpointHost) == "" || err != nil || port == 0 {
		return nil, errors.New("WireGuard endpoint requires a host and a port from 1 to 65535")
	}
	if config.MTU == 0 {
		config.MTU = DefaultMTU
	}
	if config.MTU < 576 || config.MTU > 65535 {
		return nil, errors.New("WireGuard MTU must be between 576 and 65535")
	}
	if len(config.Addresses) == 0 {
		return nil, errors.New("at least one WireGuard interface address is required")
	}
	for _, address := range config.Addresses {
		if _, err := netip.ParsePrefix(strings.TrimSpace(address)); err != nil {
			return nil, fmt.Errorf("invalid WireGuard interface address %q: %w", address, err)
		}
	}
	if len(config.AllowedIPs) == 0 {
		return nil, errors.New("at least one WireGuard allowed IP prefix is required")
	}
	for _, prefix := range config.AllowedIPs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(prefix)); err != nil {
			return nil, fmt.Errorf("invalid WireGuard allowed IP prefix %q: %w", prefix, err)
		}
	}
	for _, dns := range config.DNS {
		if _, err := netip.ParseAddr(strings.TrimSpace(dns)); err != nil {
			return nil, fmt.Errorf("invalid WireGuard DNS server %q: %w", dns, err)
		}
	}
	if config.PersistentKeepalive < 0 || config.PersistentKeepalive > 65535 {
		return nil, errors.New("WireGuard persistent keepalive must be between 0 and 65535 seconds")
	}
	return &Outbound{cfg: config, logger: logger.With("component", "wireguard_outbound")}, nil
}

func (o *Outbound) ID() string { return o.cfg.ID }

func (o *Outbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("WireGuard start context is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("WireGuard outbound is closed")
	}
	if o.started {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	addresses := make([]netip.Addr, 0, len(o.cfg.Addresses))
	for _, raw := range o.cfg.Addresses {
		prefix, _ := netip.ParsePrefix(strings.TrimSpace(raw))
		addresses = append(addresses, prefix.Addr())
	}
	dns := make([]netip.Addr, 0, len(o.cfg.DNS))
	for _, raw := range o.cfg.DNS {
		address, _ := netip.ParseAddr(strings.TrimSpace(raw))
		dns = append(dns, address)
	}
	baseDevice, network, err := netstack.CreateNetTUN(addresses, dns, o.cfg.MTU)
	if err != nil {
		return fmt.Errorf("create WireGuard userspace network: %w", err)
	}
	tunDevice := newMuxDevice(baseDevice)
	wgLogger := &device.Logger{
		// WireGuard calls both callbacks from worker goroutines. A nil callback
		// is not safe in all upstream versions (some call Verbosef directly).
		Verbosef: func(format string, args ...any) {
			o.logger.Debug("WireGuard engine", "message", fmt.Sprintf(format, args...))
		},
		Errorf: func(format string, args ...any) {
			o.logger.Error("WireGuard engine", "error", fmt.Sprintf(format, args...))
		},
	}
	wgDevice := device.NewDevice(tunDevice, conn.NewDefaultBind(), wgLogger)
	if err := wgDevice.IpcSet(o.uapiConfig()); err != nil {
		wgDevice.Close()
		return fmt.Errorf("configure WireGuard peer: %w", err)
	}
	if err := wgDevice.Up(); err != nil {
		wgDevice.Close()
		return fmt.Errorf("start WireGuard device: %w", err)
	}
	if err := ctx.Err(); err != nil {
		wgDevice.Close()
		return err
	}
	o.device = wgDevice
	o.net = network
	o.mux = tunDevice
	o.started = true
	o.logger.Info("WireGuard outbound started", "outbound_id", o.cfg.ID, "endpoint", o.cfg.Endpoint, "mtu", o.cfg.MTU)
	return nil
}

func (o *Outbound) uapiConfig() string {
	privateKey, _ := keyHex(o.cfg.PrivateKey, "private key")
	publicKey, _ := keyHex(o.cfg.PeerPublicKey, "peer public key")
	var b strings.Builder
	b.WriteString("private_key=" + privateKey + "\n")
	b.WriteString("replace_peers=true\n")
	b.WriteString("public_key=" + publicKey + "\n")
	if o.cfg.PresharedKey != "" {
		presharedKey, _ := keyHex(o.cfg.PresharedKey, "preshared key")
		b.WriteString("preshared_key=" + presharedKey + "\n")
	}
	b.WriteString("endpoint=" + o.cfg.Endpoint + "\n")
	for _, raw := range o.cfg.AllowedIPs {
		prefix, _ := netip.ParsePrefix(strings.TrimSpace(raw))
		b.WriteString("allowed_ip=" + prefix.Masked().String() + "\n")
	}
	if o.cfg.PersistentKeepalive > 0 {
		b.WriteString("persistent_keepalive_interval=" + strconv.Itoa(o.cfg.PersistentKeepalive) + "\n")
	}
	return b.String()
}

func keyHex(raw, label string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid WireGuard %s: expected a base64-encoded 32-byte key: %w", label, err)
	}
	if len(decoded) != 32 {
		return "", fmt.Errorf("invalid WireGuard %s: expected 32 bytes, got %d", label, len(decoded))
	}
	return hex.EncodeToString(decoded), nil
}

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("WireGuard dial context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(request.Destination.Network, "tcp") {
		return nil, fmt.Errorf("WireGuard stream outbound only supports TCP, got %q", request.Destination.Network)
	}
	if request.Destination.Host == "" || request.Destination.Port == 0 {
		return nil, errors.New("WireGuard destination host and port are required")
	}
	o.mu.RLock()
	network, started, closed := o.net, o.started, o.closed
	o.mu.RUnlock()
	if closed || !started || network == nil {
		return nil, errors.New("WireGuard outbound is not running")
	}
	address := net.JoinHostPort(request.Destination.Host, strconv.Itoa(int(request.Destination.Port)))
	conn, err := network.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s through WireGuard: %w", address, err)
	}
	return conn, nil
}

func (o *Outbound) ProcessPacket(ctx context.Context, data []byte, write packet.Writer) error {
	o.mu.RLock()
	mux, started, closed := o.mux, o.started, o.closed
	o.mu.RUnlock()
	if closed || !started || mux == nil {
		return errors.New("WireGuard outbound is not running")
	}
	return mux.processPacket(ctx, data, write)
}

func (o *Outbound) Status() Status {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return Status{ID: o.cfg.ID, Connected: o.started && !o.closed, Endpoint: o.cfg.Endpoint}
}

func (o *Outbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	device := o.device
	o.mu.Unlock()
	if device != nil {
		device.Close()
	}
	o.logger.Info("WireGuard outbound stopped", "outbound_id", o.cfg.ID)
	return nil
}

var _ routing.StreamOutbound = (*Outbound)(nil)
var _ packet.Outbound = (*Outbound)(nil)
