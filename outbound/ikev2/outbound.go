// Package ikev2 adapts a userspace IKEv2/IPsec tunnel to stream routing.
package ikev2

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	ipsec "github.com/n0madic/go-ipsec"
	"vpn_client/routing"
)

const DefaultHandshakeTimeout = 90 * time.Second

type Config struct {
	ID          string
	Host        string
	Port        uint16
	AuthMethod  string
	Username    string
	Password    string
	PSK         string
	LocalID     string
	LocalIDType string
	RemoteID    string
	CAFile      string
}

type Status struct {
	ID         string   `json:"id"`
	Connected  bool     `json:"connected"`
	Server     string   `json:"server"`
	LocalIP    string   `json:"localIP,omitempty"`
	LocalIP6   string   `json:"localIP6,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	AuthMethod string   `json:"authMethod"`
}

type Outbound struct {
	cfg    Config
	logger *slog.Logger

	startMu sync.Mutex
	mu      sync.RWMutex
	client  *ipsec.Client
	started bool
	closed  bool
}

func New(config Config, logger *slog.Logger) (*Outbound, error) {
	config.ID = strings.TrimSpace(config.ID)
	config.Host = strings.TrimSpace(config.Host)
	config.AuthMethod = strings.ToLower(strings.TrimSpace(config.AuthMethod))
	config.LocalID = strings.TrimSpace(config.LocalID)
	config.LocalIDType = strings.ToLower(strings.TrimSpace(config.LocalIDType))
	config.RemoteID = strings.TrimSpace(config.RemoteID)
	config.CAFile = strings.TrimSpace(config.CAFile)
	if config.ID == "" {
		return nil, errors.New("IKEv2 outbound ID is required")
	}
	if config.Host == "" || config.Port == 0 {
		return nil, errors.New("IKEv2 server host and port are required")
	}
	if strings.ContainsAny(config.Host, " \t\r\n") {
		return nil, errors.New("IKEv2 server host must not contain whitespace")
	}
	if config.AuthMethod != "eap_mschapv2" && config.AuthMethod != "psk" {
		return nil, errors.New("IKEv2 authentication must be EAP-MSCHAPv2 or PSK")
	}
	if config.LocalIDType == "" {
		config.LocalIDType = "fqdn"
	}
	if config.LocalIDType != "fqdn" && config.LocalIDType != "email" {
		return nil, errors.New("IKEv2 local identity type must be FQDN or email")
	}
	if config.RemoteID != "" && config.AuthMethod == "eap_mschapv2" && strings.ContainsAny(config.RemoteID, " \t\r\n") {
		return nil, errors.New("IKEv2 expected server identity must not contain whitespace")
	}
	if config.AuthMethod == "psk" {
		if config.PSK == "" {
			return nil, errors.New("IKEv2 pre-shared key is required")
		}
		if config.LocalID == "" {
			return nil, errors.New("IKEv2 local identity is required for PSK authentication")
		}
	} else if config.Username == "" || config.Password == "" {
		return nil, errors.New("IKEv2 EAP username and password are required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Outbound{cfg: config, logger: logger.With("component", "ikev2_outbound")}, nil
}

func (o *Outbound) ID() string { return o.cfg.ID }

func (o *Outbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("IKEv2 start context is required")
	}
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.mu.RLock()
	if o.closed {
		o.mu.RUnlock()
		return errors.New("IKEv2 outbound is closed")
	}
	if o.started {
		o.mu.RUnlock()
		return nil
	}
	o.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	pool, err := loadRootCAs(o.cfg.CAFile)
	if err != nil {
		return err
	}
	ikeConfig := ipsec.Config{
		Server:  net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))),
		LocalID: localIdentity(o.cfg.LocalID, o.cfg.LocalIDType),
		RootCAs: pool,
		Logger:  o.logger,
	}
	if o.cfg.RemoteID != "" {
		ikeConfig.RemoteID = ipsec.FQDN(o.cfg.RemoteID)
	}
	if o.cfg.AuthMethod == "psk" {
		ikeConfig.PSK = o.cfg.PSK
	} else {
		ikeConfig.EAP = ipsec.EAPMSCHAPv2{Username: o.cfg.Username, Password: o.cfg.Password}
	}
	dialCtx, cancel := context.WithTimeout(ctx, DefaultHandshakeTimeout)
	client, err := ipsec.Dial(dialCtx, ikeConfig)
	cancel()
	if err != nil {
		return fmt.Errorf("establish IKEv2/IPsec tunnel: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = client.Close()
		return err
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		_ = client.Close()
		return errors.New("IKEv2 outbound was closed during startup")
	}
	o.client = client
	o.started = true
	o.mu.Unlock()
	o.logger.Info("IKEv2/IPsec outbound connected", "outbound_id", o.cfg.ID, "server", ikeConfig.Server, "auth_method", o.cfg.AuthMethod, "local_ip", client.LocalIP(), "local_ip6", client.LocalIP6())
	return nil
}

func localIdentity(value, kind string) ipsec.Identity {
	if value == "" {
		return ipsec.Identity{}
	}
	if kind == "email" {
		return ipsec.Email(value)
	}
	return ipsec.FQDN(value)
}

func loadRootCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read IKEv2 CA certificate file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("IKEv2 CA certificate file contains no valid PEM certificates")
	}
	return pool, nil
}

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("IKEv2 dial context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(request.Destination.Network, "tcp") {
		return nil, fmt.Errorf("IKEv2 stream outbound only supports TCP, got %q", request.Destination.Network)
	}
	host := strings.TrimSpace(request.Destination.Host)
	if host == "" || request.Destination.Port == 0 {
		return nil, errors.New("IKEv2 destination host and port are required")
	}
	o.mu.RLock()
	client, started, closed := o.client, o.started, o.closed
	o.mu.RUnlock()
	if closed || !started || client == nil {
		return nil, errors.New("IKEv2 outbound is not running")
	}
	address, err := destinationIP(ctx, client, host)
	if err != nil {
		return nil, fmt.Errorf("resolve destination through IKEv2 tunnel: %w", err)
	}
	conn, err := client.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(int(request.Destination.Port))))
	if err != nil {
		return nil, fmt.Errorf("dial %s through IKEv2/IPsec: %w", net.JoinHostPort(host, strconv.Itoa(int(request.Destination.Port))), err)
	}
	return conn, nil
}

func destinationIP(ctx context.Context, client *ipsec.Client, host string) (netip.Addr, error) {
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return address, nil
	}
	addresses, err := client.Resolver("").LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, address := range addresses {
		if address.IsValid() {
			return address, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IP address returned for %q", host)
}

func (o *Outbound) Status() Status {
	o.mu.RLock()
	defer o.mu.RUnlock()
	status := Status{
		ID:         o.cfg.ID,
		Connected:  o.started && !o.closed,
		Server:     net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))),
		AuthMethod: o.cfg.AuthMethod,
	}
	if o.client != nil {
		if address := o.client.LocalIP(); address.IsValid() {
			status.LocalIP = address.String()
		}
		if address := o.client.LocalIP6(); address.IsValid() {
			status.LocalIP6 = address.String()
		}
		for _, address := range o.client.DNS() {
			status.DNS = append(status.DNS, address.String())
		}
		for _, address := range o.client.DNS6() {
			status.DNS = append(status.DNS, address.String())
		}
	}
	return status
}

func (o *Outbound) Close() error {
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	client := o.client
	o.client = nil
	o.mu.Unlock()
	if client != nil {
		if err := client.Close(); err != nil {
			return fmt.Errorf("close IKEv2/IPsec tunnel: %w", err)
		}
	}
	o.logger.Info("IKEv2/IPsec outbound stopped", "outbound_id", o.cfg.ID)
	return nil
}

var _ routing.StreamOutbound = (*Outbound)(nil)
