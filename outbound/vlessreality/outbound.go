// Package vlessreality adapts Xray's in-process VLESS/REALITY client to stream routing.
package vlessreality

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"

	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	xproxyman "github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	xprotocol "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xuuid "github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	xvless "github.com/xtls/xray-core/proxy/vless"
	xvlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	xinternet "github.com/xtls/xray-core/transport/internet"
	xreality "github.com/xtls/xray-core/transport/internet/reality"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"vpn_client/routing"
)

const VisionFlow = "xtls-rprx-vision"

type Config struct {
	ID          string
	Host        string
	Port        uint16
	UUID        string
	ServerName  string
	PublicKey   string
	ShortID     string
	Fingerprint string
	Flow        string
	SpiderX     string
}

type Status struct {
	ID          string `json:"id"`
	Connected   bool   `json:"connected"`
	Server      string `json:"server"`
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	Flow        string `json:"flow,omitempty"`
}

type Outbound struct {
	cfg    Config
	logger *slog.Logger

	startMu sync.Mutex
	mu      sync.RWMutex
	client  *core.Instance
	started bool
	closed  bool
}

func New(config Config, logger *slog.Logger) (*Outbound, error) {
	config.ID = strings.TrimSpace(config.ID)
	config.Host = strings.Trim(strings.TrimSpace(config.Host), "[]")
	config.UUID = strings.TrimSpace(config.UUID)
	config.ServerName = strings.TrimSpace(config.ServerName)
	config.PublicKey = strings.TrimSpace(config.PublicKey)
	config.ShortID = strings.TrimSpace(config.ShortID)
	config.Fingerprint = strings.ToLower(strings.TrimSpace(config.Fingerprint))
	config.Flow = strings.TrimSpace(config.Flow)
	config.SpiderX = strings.TrimSpace(config.SpiderX)

	if config.ID == "" {
		return nil, errors.New("VLESS/REALITY outbound ID is required")
	}
	if config.Host == "" || config.Port == 0 {
		return nil, errors.New("VLESS/REALITY server host and port are required")
	}
	if strings.ContainsAny(config.Host, " \t\r\n/") {
		return nil, errors.New("VLESS/REALITY server host is invalid")
	}
	if len(config.UUID) != 36 {
		return nil, errors.New("VLESS user ID must be a UUID")
	}
	if _, err := xuuid.ParseString(config.UUID); err != nil {
		return nil, fmt.Errorf("parse VLESS user ID: %w", err)
	}
	if config.ServerName == "" || strings.ContainsAny(config.ServerName, " \t\r\n/") {
		return nil, errors.New("REALITY server name is required and must be a hostname")
	}
	if _, err := decodePublicKey(config.PublicKey); err != nil {
		return nil, err
	}
	if _, err := decodeShortID(config.ShortID); err != nil {
		return nil, err
	}
	if config.Fingerprint == "" {
		config.Fingerprint = "chrome"
	}
	if xraytls.GetFingerprint(config.Fingerprint) == nil {
		return nil, fmt.Errorf("unsupported REALITY TLS fingerprint %q", config.Fingerprint)
	}
	if config.Flow != "" && config.Flow != VisionFlow {
		return nil, fmt.Errorf("unsupported VLESS flow %q", config.Flow)
	}
	if config.SpiderX != "" && !strings.HasPrefix(config.SpiderX, "/") {
		return nil, errors.New("REALITY SpiderX must be empty or start with /")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Outbound{cfg: config, logger: logger.With("component", "vless_reality_outbound")}, nil
}

func (o *Outbound) ID() string { return o.cfg.ID }

func (o *Outbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("VLESS/REALITY start context is required")
	}
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.mu.RLock()
	if o.closed {
		o.mu.RUnlock()
		return errors.New("VLESS/REALITY outbound is closed")
	}
	if o.started {
		o.mu.RUnlock()
		return nil
	}
	o.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	publicKey, err := decodePublicKey(o.cfg.PublicKey)
	if err != nil {
		return err
	}
	shortID, err := decodeShortID(o.cfg.ShortID)
	if err != nil {
		return err
	}
	account := &xvless.Account{Id: o.cfg.UUID, Flow: o.cfg.Flow}
	server := &xprotocol.ServerEndpoint{
		Address: protoAddress(o.cfg.Host),
		Port:    uint32(o.cfg.Port),
		User: &xprotocol.User{
			Account: serial.ToTypedMessage(account),
		},
	}
	realityConfig := &xreality.Config{
		ServerName:  o.cfg.ServerName,
		Fingerprint: o.cfg.Fingerprint,
		PublicKey:   publicKey,
		ShortId:     shortID,
		SpiderX:     o.cfg.SpiderX,
	}
	streamConfig := &xinternet.StreamConfig{
		ProtocolName: "tcp",
		SecurityType: serial.GetMessageType(realityConfig),
		SecuritySettings: []*serial.TypedMessage{
			serial.ToTypedMessage(realityConfig),
		},
	}
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&xdispatcher.Config{}),
			serial.ToTypedMessage(&xproxyman.InboundConfig{}),
			serial.ToTypedMessage(&xproxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag:            "vless-reality",
			SenderSettings: serial.ToTypedMessage(streamConfig),
			ProxySettings:  serial.ToTypedMessage(&xvlessout.Config{Vnext: server}),
		}},
	}
	client, err := core.NewWithContext(ctx, config)
	if err != nil {
		return fmt.Errorf("initialize Xray VLESS/REALITY client: %w", err)
	}
	if err := client.Start(); err != nil {
		_ = client.Close()
		return fmt.Errorf("start Xray VLESS/REALITY client: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = client.Close()
		return err
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		_ = client.Close()
		return errors.New("VLESS/REALITY outbound was closed during startup")
	}
	o.client = client
	o.started = true
	o.mu.Unlock()
	o.logger.Info("VLESS/REALITY outbound started", "outbound_id", o.cfg.ID, "server", net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))), "flow", o.cfg.Flow, "fingerprint", o.cfg.Fingerprint)
	return nil
}

func protoAddress(value string) *xnet.IPOrDomain {
	address := xnet.ParseAddress(value)
	if address.Family().IsIP() {
		return &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Ip{Ip: address.IP()}}
	}
	return &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: address.Domain()}}
}

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("VLESS/REALITY dial context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(request.Destination.Network, "tcp") {
		return nil, fmt.Errorf("VLESS/REALITY stream outbound only supports TCP, got %q", request.Destination.Network)
	}
	host := strings.TrimSpace(request.Destination.Host)
	port := request.Destination.Port
	if host == "" || port == 0 {
		return nil, errors.New("VLESS/REALITY destination host and port are required")
	}
	o.mu.RLock()
	client, started, closed := o.client, o.started, o.closed
	o.mu.RUnlock()
	if closed || !started || client == nil {
		return nil, errors.New("VLESS/REALITY outbound is not running")
	}
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)))
	if err != nil {
		return nil, fmt.Errorf("dial %s through VLESS/REALITY: %w", net.JoinHostPort(host, strconv.Itoa(int(port))), err)
	}
	return conn, nil
}

func (o *Outbound) Status() Status {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return Status{
		ID:          o.cfg.ID,
		Connected:   o.started && !o.closed,
		Server:      net.JoinHostPort(o.cfg.Host, strconv.Itoa(int(o.cfg.Port))),
		ServerName:  o.cfg.ServerName,
		Fingerprint: o.cfg.Fingerprint,
		Flow:        o.cfg.Flow,
	}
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
			return fmt.Errorf("close Xray VLESS/REALITY client: %w", err)
		}
	}
	o.logger.Info("VLESS/REALITY outbound stopped", "outbound_id", o.cfg.ID)
	return nil
}

func decodePublicKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		decoded, err := encoding.DecodeString(value)
		if err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("REALITY public key must be a valid base64-encoded 32-byte X25519 key")
}

func decodeShortID(value string) ([]byte, error) {
	if value == "" {
		return []byte{}, nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) > 8 {
		return nil, errors.New("REALITY short ID must be even-length hexadecimal with at most 16 characters")
	}
	return decoded, nil
}

var _ routing.StreamOutbound = (*Outbound)(nil)
