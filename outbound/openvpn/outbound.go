// Package openvpn implements a userspace OpenVPN outbound. It uses the
// pure-Go OpenVPN client and a userspace IP stack, so it does not install a
// platform driver or require an OpenVPN shared library.
package openvpn

import (
	"context"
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

	ovpnclient "github.com/n0madic/go-openvpn"
	"github.com/n0madic/go-openvpn/pkg/ovpn"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"vpn_client/routing"
	"vpn_client/routing/packet"
)

const (
	DefaultMTU          = 1500
	DefaultHandshakeTTL = 45 * time.Second
	maxTrackedFlows     = 8192
	flowLifetime        = 2 * time.Minute
)

type Config struct {
	ID          string
	ProfilePath string
	ProfileText string
	Username    string
	Password    string
	DNS         []string
}

type Status struct {
	ID        string `json:"id"`
	Connected bool   `json:"connected"`
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
	Error     string `json:"error,omitempty"`
}

type flow struct {
	ctx     context.Context
	write   packet.Writer
	updated time.Time
}

type Outbound struct {
	cfg    Config
	logger *slog.Logger

	opMu sync.Mutex
	mu   sync.RWMutex

	ctx       context.Context
	cancel    context.CancelFunc
	client    *ovpnclient.Client
	stackDev  wgtun.Device
	stack     *netstack.Net
	started   bool
	closed    bool
	lastError string
	writeMu   sync.Mutex
	pumpWG    sync.WaitGroup
	stackOnce sync.Once

	flowMu sync.Mutex
	flows  map[string]flow
}

func New(config Config, logger *slog.Logger) (*Outbound, error) {
	config.ID = strings.TrimSpace(config.ID)
	config.ProfilePath = strings.TrimSpace(config.ProfilePath)
	if config.ID == "" {
		return nil, errors.New("OpenVPN outbound ID is required")
	}
	if config.ProfilePath == "" && strings.TrimSpace(config.ProfileText) == "" {
		return nil, errors.New("OpenVPN configuration is required")
	}
	for _, server := range config.DNS {
		if _, err := netip.ParseAddr(strings.TrimSpace(server)); err != nil {
			return nil, fmt.Errorf("invalid OpenVPN DNS server %q: %w", server, err)
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Outbound{cfg: config, logger: logger.With("component", "openvpn_outbound"), flows: make(map[string]flow)}, nil
}

func (o *Outbound) ID() string { return o.cfg.ID }

func (o *Outbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("OpenVPN start context is required")
	}
	o.opMu.Lock()
	defer o.opMu.Unlock()
	o.mu.RLock()
	if o.closed {
		o.mu.RUnlock()
		return errors.New("OpenVPN outbound is closed")
	}
	if o.started {
		o.mu.RUnlock()
		return nil
	}
	o.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	parseOptions := &ovpn.ParseOptions{
		Username:   o.cfg.Username,
		Password:   o.cfg.Password,
		AllRemotes: true,
		InlineOnly: o.cfg.ProfileText != "",
		Warn: func(line int, directive, reason string) {
			o.logger.Warn("OpenVPN profile directive ignored", "line", line, "directive", directive, "reason", reason)
		},
	}
	var profile *ovpn.Parsed
	var err error
	if o.cfg.ProfileText != "" {
		profile, err = ovpn.Parse(strings.NewReader(o.cfg.ProfileText), parseOptions)
	} else {
		profile, err = ovpn.ParseFile(o.cfg.ProfilePath, parseOptions)
	}
	if err != nil {
		return fmt.Errorf("parse OpenVPN configuration: %w", err)
	}
	profile.Config.Logger = o.logger
	profile.Config.AutoReconnect = true
	profile.Config.HandshakeTimeout = DefaultHandshakeTTL

	dialCtx, cancelDial := context.WithTimeout(ctx, DefaultHandshakeTTL)
	client, err := ovpnclient.Dial(dialCtx, profile.Config)
	cancelDial()
	if err != nil {
		return fmt.Errorf("connect OpenVPN profile: %w", err)
	}

	addresses, dns := tunnelAddresses(client.PushedOptions(), o.cfg.DNS)
	if len(addresses) == 0 {
		_ = client.Close()
		return errors.New("OpenVPN server did not provide an IPv4 or IPv6 tunnel address")
	}
	mtu := client.TunnelMTU()
	if mtu < 576 || mtu > 65535 {
		mtu = DefaultMTU
	}
	stackDevice, stack, err := netstack.CreateNetTUN(addresses, dns, mtu)
	if err != nil {
		_ = client.Close()
		return fmt.Errorf("create OpenVPN userspace network: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = stackDevice.Close()
		_ = client.Close()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		cancel()
		_ = stackDevice.Close()
		_ = client.Close()
		return errors.New("OpenVPN outbound was closed during startup")
	}
	o.ctx, o.cancel, o.client, o.stackDev, o.stack = ctx, cancel, client, stackDevice, stack
	o.started = true
	o.lastError = ""
	o.pumpWG.Add(2)
	o.mu.Unlock()
	go o.stackToTunnel()
	go o.tunnelToStack()
	go o.watchClient(client, ctx)
	endpoint := client.Endpoint()
	o.logger.Info("OpenVPN outbound connected", "outbound_id", o.cfg.ID, "endpoint", endpoint.RemoteAddr, "transport", endpoint.Network)
	return nil
}

func tunnelAddresses(pushed ovpnclient.PushReply, overrides []string) ([]netip.Addr, []netip.Addr) {
	addresses := make([]netip.Addr, 0, 2)
	if pushed.LocalIP.IsValid() {
		addresses = append(addresses, pushed.LocalIP)
	}
	if pushed.LocalIP6.IsValid() {
		addresses = append(addresses, pushed.LocalIP6.Addr())
	}
	if len(overrides) > 0 {
		dns := make([]netip.Addr, 0, len(overrides))
		for _, raw := range overrides {
			address, _ := netip.ParseAddr(strings.TrimSpace(raw))
			dns = append(dns, address)
		}
		return addresses, dns
	}
	return addresses, append([]netip.Addr(nil), pushed.DNS...)
}

func (o *Outbound) stackToTunnel() {
	defer o.pumpWG.Done()
	buf := make([]byte, 65535)
	for {
		o.mu.RLock()
		device, client, ctx := o.stackDev, o.client, o.ctx
		o.mu.RUnlock()
		if device == nil || client == nil || ctx == nil {
			return
		}
		sizes := []int{0}
		n, err := device.Read([][]byte{buf}, sizes, 0)
		if err != nil {
			if ctx.Err() == nil {
				o.setError(fmt.Errorf("read userspace network packet: %w", err))
			}
			return
		}
		for index := 0; index < n; index++ {
			if err := o.writeTunnelPacket(client, buf[:sizes[index]]); err != nil {
				if ctx.Err() == nil {
					o.setError(fmt.Errorf("send packet through OpenVPN: %w", err))
				}
				return
			}
		}
	}
}

func (o *Outbound) tunnelToStack() {
	defer o.pumpWG.Done()
	buf := make([]byte, 65535)
	for {
		o.mu.RLock()
		client, device, ctx := o.client, o.stackDev, o.ctx
		o.mu.RUnlock()
		if client == nil || device == nil || ctx == nil {
			return
		}
		n, err := client.Tunnel().Read(buf)
		if err != nil {
			if ctx.Err() == nil {
				o.setError(fmt.Errorf("receive packet from OpenVPN: %w", err))
			}
			return
		}
		if n == 0 {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		key, _, keyErr := packetFlowKeys(data)
		if keyErr == nil {
			o.flowMu.Lock()
			tracked, ok := o.flows[key]
			if ok && time.Since(tracked.updated) > flowLifetime {
				delete(o.flows, key)
				ok = false
			}
			if ok {
				tracked.updated = time.Now()
				o.flows[key] = tracked
			}
			o.flowMu.Unlock()
			if ok {
				if tracked.ctx.Err() == nil {
					if err := tracked.write(tracked.ctx, data); err != nil && tracked.ctx.Err() == nil {
						o.logger.Debug("write OpenVPN packet response", "error", err)
					}
				}
				continue
			}
		}
		if _, err := device.Write([][]byte{data}, 0); err != nil && ctx.Err() == nil {
			o.setError(fmt.Errorf("inject packet into userspace network: %w", err))
			return
		}
	}
}

func (o *Outbound) watchClient(client *ovpnclient.Client, ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-client.Unrecoverable():
		o.setError(ovpnclient.ErrReconnectGaveUp)
	}
}

func (o *Outbound) setError(err error) {
	o.mu.Lock()
	var cancel context.CancelFunc
	var client *ovpnclient.Client
	var stackDevice wgtun.Device
	if !o.closed && o.ctx != nil && o.ctx.Err() == nil {
		o.lastError = err.Error()
		cancel, client, stackDevice = o.cancel, o.client, o.stackDev
		o.logger.Error("OpenVPN data path failed", "outbound_id", o.cfg.ID, "error", err)
	}
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if client != nil {
		_ = client.Close()
	}
	if stackDevice != nil {
		_ = o.closeStackDevice(stackDevice)
	}
}

func (o *Outbound) closeStackDevice(device wgtun.Device) error {
	if device == nil {
		return nil
	}
	var err error
	o.stackOnce.Do(func() { err = device.Close() })
	return err
}

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("OpenVPN dial context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(request.Destination.Network, "tcp") {
		return nil, fmt.Errorf("OpenVPN stream outbound only supports TCP, got %q", request.Destination.Network)
	}
	if strings.TrimSpace(request.Destination.Host) == "" || request.Destination.Port == 0 {
		return nil, errors.New("OpenVPN destination host and port are required")
	}
	o.mu.RLock()
	stack, started, closed, lastErr := o.stack, o.started, o.closed, o.lastError
	o.mu.RUnlock()
	if closed || !started || stack == nil {
		if lastErr != "" {
			return nil, fmt.Errorf("OpenVPN outbound is unhealthy: %s", lastErr)
		}
		return nil, errors.New("OpenVPN outbound is not running")
	}
	address := net.JoinHostPort(request.Destination.Host, strconv.Itoa(int(request.Destination.Port)))
	conn, err := stack.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s through OpenVPN: %w", address, err)
	}
	return conn, nil
}

func (o *Outbound) ProcessPacket(ctx context.Context, data []byte, write packet.Writer) error {
	if ctx == nil || write == nil {
		return errors.New("OpenVPN packet context and response writer are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, reverse, err := packetFlowKeys(data)
	if err != nil {
		return err
	}
	o.mu.RLock()
	client, started, closed := o.client, o.started, o.closed
	o.mu.RUnlock()
	if closed || !started || client == nil {
		return errors.New("OpenVPN outbound is not running")
	}
	if reverse != "" {
		o.flowMu.Lock()
		if len(o.flows) >= maxTrackedFlows {
			o.pruneFlowsLocked(time.Now())
		}
		if len(o.flows) >= maxTrackedFlows {
			var oldestKey string
			var oldest time.Time
			for key, candidate := range o.flows {
				if oldestKey == "" || candidate.updated.Before(oldest) {
					oldestKey, oldest = key, candidate.updated
				}
			}
			delete(o.flows, oldestKey)
		}
		o.flows[reverse] = flow{ctx: ctx, write: write, updated: time.Now()}
		o.flowMu.Unlock()
	}
	if err := o.writeTunnelPacket(client, data); err != nil {
		return fmt.Errorf("write packet to OpenVPN tunnel: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (o *Outbound) writeTunnelPacket(client *ovpnclient.Client, data []byte) error {
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	_, err := client.Tunnel().Write(data)
	return err
}

func (o *Outbound) pruneFlowsLocked(now time.Time) {
	for key, candidate := range o.flows {
		if candidate.ctx.Err() != nil || now.Sub(candidate.updated) > flowLifetime {
			delete(o.flows, key)
		}
	}
}

func packetFlowKeys(data []byte) (string, string, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return "", "", err
	}
	offset := 0
	if metadata.Version == 4 {
		offset = int(data[0]&0x0f) * 4
	} else {
		offset = 40
	}
	var sourcePort, destinationPort uint16
	if (metadata.Protocol == 6 || metadata.Protocol == 17) && len(data) >= offset+4 {
		sourcePort = uint16(data[offset])<<8 | uint16(data[offset+1])
		destinationPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
	}
	forward := flowKey(metadata.Source, metadata.Destination, metadata.Protocol, sourcePort, destinationPort)
	reverse := flowKey(metadata.Destination, metadata.Source, metadata.Protocol, destinationPort, sourcePort)
	return forward, reverse, nil
}

func flowKey(source, destination netip.Addr, protocol uint8, sourcePort, destinationPort uint16) string {
	return source.String() + "/" + destination.String() + "/" + strconv.Itoa(int(protocol)) + "/" + strconv.Itoa(int(sourcePort)) + "/" + strconv.Itoa(int(destinationPort))
}

func (o *Outbound) Status() Status {
	o.mu.RLock()
	defer o.mu.RUnlock()
	status := Status{ID: o.cfg.ID, Connected: o.started && !o.closed && o.lastError == "", Error: o.lastError}
	if o.client != nil {
		endpoint := o.client.Endpoint()
		status.Endpoint = endpoint.RemoteAddr
		status.Transport = strings.ToUpper(endpoint.Network)
	}
	return status
}

func (o *Outbound) Close() error {
	o.opMu.Lock()
	defer o.opMu.Unlock()
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	cancel, client, stackDevice := o.cancel, o.client, o.stackDev
	o.client, o.stackDev, o.stack = nil, nil, nil
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var closeErr error
	if client != nil {
		closeErr = errors.Join(closeErr, client.Close())
	}
	if stackDevice != nil {
		closeErr = errors.Join(closeErr, o.closeStackDevice(stackDevice))
	}
	o.pumpWG.Wait()
	o.logger.Info("OpenVPN outbound stopped", "outbound_id", o.cfg.ID)
	return closeErr
}

var _ routing.StreamOutbound = (*Outbound)(nil)
var _ packet.Outbound = (*Outbound)(nil)
var _ io.Closer = (*Outbound)(nil)
