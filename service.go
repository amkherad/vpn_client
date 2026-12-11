package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"vpn_client/inbound/proxy"
	"vpn_client/inbound/proxy/systemproxy"
	tunInbound "vpn_client/inbound/tun"
	ikev2outbound "vpn_client/outbound/ikev2"
	ovpnoutbound "vpn_client/outbound/openvpn"
	ssoutbound "vpn_client/outbound/shadowsocks"
	sshoutbound "vpn_client/outbound/ssh"
	vlessrealityoutbound "vpn_client/outbound/vlessreality"
	wgoutbound "vpn_client/outbound/wireguard"
	"vpn_client/routing"
	"vpn_client/routing/direct"
	"vpn_client/routing/packet"
	"vpn_client/routing/packet/streambridge"
	"vpn_client/routing/rules"
	"vpn_client/routing/trafficprocess"
	"vpn_client/startup"
)

// UIService exposes the tunnel lifecycle to the Wails frontend.
// Keep methods here small; tunnel behavior belongs in App and TunnelProvider.
type UIService struct {
	app                   *App
	logbuf                *LogBuffer
	logger                *slog.Logger
	runtime               *proxy.InboundRuntime
	tunMu                 sync.Mutex
	tunRouters            map[string]*packet.Router
	proxyMu               sync.Mutex
	proxyController       systemproxy.Controller
	proxyInboundID        string
	sshMu                 sync.Mutex
	sshPools              map[string]*sshoutbound.Pool
	wireGuardMu           sync.Mutex
	wireGuardPools        map[string]*wgoutbound.Outbound
	openVPNMu             sync.Mutex
	openVPNOutbounds      map[string]*ovpnoutbound.Outbound
	shadowsocksMu         sync.Mutex
	shadowsocksOutbounds  map[string]*ssoutbound.Outbound
	ikev2Mu               sync.Mutex
	ikev2Outbounds        map[string]*ikev2outbound.Outbound
	vlessRealityMu        sync.Mutex
	vlessRealityOutbounds map[string]*vlessrealityoutbound.Outbound
	processMu             sync.Mutex
	processCache          map[string]trafficprocess.Info
	trayPreferenceMu      sync.RWMutex
	applyTrayPreference   func(bool)
}

type SSHOutboundRequest struct {
	ID                        string `json:"id"`
	Host                      string `json:"host"`
	Port                      uint16 `json:"port"`
	Username                  string `json:"username"`
	AuthMethod                string `json:"authMethod"`
	Password                  string `json:"password"`
	PrivateKey                string `json:"privateKey"`
	ConcurrentConnections     int    `json:"concurrentConnections"`
	HealthCheckIntervalMillis int    `json:"healthCheckIntervalMillis"`
}

type WireGuardOutboundRequest struct {
	ID                  string   `json:"id"`
	PrivateKey          string   `json:"privateKey"`
	PeerPublicKey       string   `json:"peerPublicKey"`
	PresharedKey        string   `json:"presharedKey"`
	Endpoint            string   `json:"endpoint"`
	Addresses           []string `json:"addresses"`
	DNS                 []string `json:"dns"`
	AllowedIPs          []string `json:"allowedIPs"`
	MTU                 int      `json:"mtu"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
}

type OpenVPNOutboundRequest struct {
	ID          string   `json:"id"`
	ProfilePath string   `json:"profilePath"`
	ProfileText string   `json:"profileText"`
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	DNS         []string `json:"dns"`
}

type ShadowsocksOutboundRequest struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

type IKEv2OutboundRequest struct {
	ID          string `json:"id"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	AuthMethod  string `json:"authMethod"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	PSK         string `json:"psk"`
	LocalID     string `json:"localID"`
	LocalIDType string `json:"localIDType"`
	RemoteID    string `json:"remoteID"`
	CAFile      string `json:"caFile"`
}

type VLESSRealityOutboundRequest struct {
	ID          string `json:"id"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	UUID        string `json:"uuid"`
	ServerName  string `json:"serverName"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortID"`
	Fingerprint string `json:"fingerprint"`
	Flow        string `json:"flow"`
	SpiderX     string `json:"spiderX"`
}

type SystemProxyStatus struct {
	Enabled   bool   `json:"enabled"`
	InboundID string `json:"inboundId"`
}

type TunInboundRequest struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	InterfaceName     string        `json:"interfaceName"`
	MTU               int           `json:"mtu"`
	Addresses         []string      `json:"addresses"`
	Routes            []string      `json:"routes"`
	ExcludedEndpoints []string      `json:"excludedEndpoints"`
	OutboundID        string        `json:"outboundId"`
	RouteRules        []rules.Route `json:"routeRules"`
}

func NewUIService(app *App, logbuf *LogBuffer, logger *slog.Logger) *UIService {
	return &UIService{app: app, logbuf: logbuf, logger: logger, runtime: proxy.NewInboundRuntime(logger), tunRouters: make(map[string]*packet.Router), proxyController: systemproxy.NewController(), sshPools: make(map[string]*sshoutbound.Pool), wireGuardPools: make(map[string]*wgoutbound.Outbound), openVPNOutbounds: make(map[string]*ovpnoutbound.Outbound), shadowsocksOutbounds: make(map[string]*ssoutbound.Outbound), ikev2Outbounds: make(map[string]*ikev2outbound.Outbound), vlessRealityOutbounds: make(map[string]*vlessrealityoutbound.Outbound), processCache: make(map[string]trafficprocess.Info)}
}

func (s *UIService) StartVLESSRealityOutbound(request VLESSRealityOutboundRequest) (vlessrealityoutbound.Status, error) {
	s.vlessRealityMu.Lock()
	defer s.vlessRealityMu.Unlock()
	id := strings.TrimSpace(request.ID)
	if existing := s.vlessRealityOutbounds[id]; existing != nil {
		if status := existing.Status(); status.Connected {
			return status, nil
		}
		s.runtime.RemoveOutbound(id)
		if err := existing.Close(); err != nil {
			return existing.Status(), fmt.Errorf("close failed VLESS/REALITY outbound before reconnect: %w", err)
		}
		delete(s.vlessRealityOutbounds, id)
	}
	outbound, err := vlessrealityoutbound.New(vlessrealityoutbound.Config{
		ID: request.ID, Host: request.Host, Port: request.Port, UUID: request.UUID,
		ServerName: request.ServerName, PublicKey: request.PublicKey, ShortID: request.ShortID,
		Fingerprint: request.Fingerprint, Flow: request.Flow, SpiderX: request.SpiderX,
	}, s.logger)
	if err != nil {
		s.logger.Warn("VLESS/REALITY outbound configuration rejected", "outbound_id", id, "error", err)
		return vlessrealityoutbound.Status{}, err
	}
	if err := outbound.Start(context.Background()); err != nil {
		_ = outbound.Close()
		s.logger.Error("VLESS/REALITY outbound startup failed", "outbound_id", id, "server", strings.TrimSpace(request.Host), "error", err)
		return vlessrealityoutbound.Status{}, err
	}
	if err := s.runtime.RegisterOutbound(outbound.ID(), outbound); err != nil {
		_ = outbound.Close()
		return vlessrealityoutbound.Status{}, err
	}
	s.vlessRealityOutbounds[outbound.ID()] = outbound
	status := outbound.Status()
	s.logger.Info("VLESS/REALITY outbound ready", "outbound_id", outbound.ID(), "server", status.Server, "server_name", status.ServerName, "flow", status.Flow)
	return status, nil
}

func (s *UIService) GetVLESSRealityOutboundStatuses() []vlessrealityoutbound.Status {
	s.vlessRealityMu.Lock()
	defer s.vlessRealityMu.Unlock()
	statuses := make([]vlessrealityoutbound.Status, 0, len(s.vlessRealityOutbounds))
	for _, outbound := range s.vlessRealityOutbounds {
		statuses = append(statuses, outbound.Status())
	}
	return statuses
}

func (s *UIService) StopVLESSRealityOutbound(id string) error {
	s.vlessRealityMu.Lock()
	defer s.vlessRealityMu.Unlock()
	id = strings.TrimSpace(id)
	outbound := s.vlessRealityOutbounds[id]
	if outbound == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.vlessRealityOutbounds, id)
	if err := outbound.Close(); err != nil {
		s.logger.Warn("VLESS/REALITY outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("VLESS/REALITY outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) SelectIKEv2CAFile() (string, error) {
	path, err := application.Get().Dialog.OpenFile().
		SetTitle("Select IKEv2 CA certificate").
		AddFilter("PEM certificates", "*.pem;*.crt;*.cer").
		PromptForSingleSelection()
	if err != nil {
		return "", err
	}
	return path, nil
}

func (s *UIService) StartIKEv2Outbound(request IKEv2OutboundRequest) (ikev2outbound.Status, error) {
	s.ikev2Mu.Lock()
	defer s.ikev2Mu.Unlock()
	id := strings.TrimSpace(request.ID)
	if existing := s.ikev2Outbounds[id]; existing != nil {
		if status := existing.Status(); status.Connected {
			return status, nil
		}
		s.runtime.RemoveOutbound(id)
		if err := existing.Close(); err != nil {
			return existing.Status(), fmt.Errorf("close failed IKEv2 outbound before reconnect: %w", err)
		}
		delete(s.ikev2Outbounds, id)
	}
	outbound, err := ikev2outbound.New(ikev2outbound.Config{
		ID: request.ID, Host: request.Host, Port: request.Port, AuthMethod: request.AuthMethod,
		Username: request.Username, Password: request.Password, PSK: request.PSK,
		LocalID: request.LocalID, LocalIDType: request.LocalIDType, RemoteID: request.RemoteID, CAFile: request.CAFile,
	}, s.logger)
	if err != nil {
		s.logger.Warn("IKEv2 outbound configuration rejected", "outbound_id", id, "error", err)
		return ikev2outbound.Status{}, err
	}
	if err := outbound.Start(context.Background()); err != nil {
		_ = outbound.Close()
		s.logger.Error("IKEv2 outbound startup failed", "outbound_id", id, "server", strings.TrimSpace(request.Host), "auth_method", strings.TrimSpace(request.AuthMethod), "error", err)
		return ikev2outbound.Status{}, err
	}
	if err := s.runtime.RegisterOutbound(outbound.ID(), outbound); err != nil {
		_ = outbound.Close()
		return ikev2outbound.Status{}, err
	}
	s.ikev2Outbounds[outbound.ID()] = outbound
	status := outbound.Status()
	s.logger.Info("IKEv2 outbound connected", "outbound_id", outbound.ID(), "server", status.Server, "auth_method", status.AuthMethod, "local_ip", status.LocalIP, "local_ip6", status.LocalIP6)
	return status, nil
}

func (s *UIService) GetIKEv2OutboundStatuses() []ikev2outbound.Status {
	s.ikev2Mu.Lock()
	defer s.ikev2Mu.Unlock()
	statuses := make([]ikev2outbound.Status, 0, len(s.ikev2Outbounds))
	for _, outbound := range s.ikev2Outbounds {
		statuses = append(statuses, outbound.Status())
	}
	return statuses
}

func (s *UIService) StopIKEv2Outbound(id string) error {
	s.ikev2Mu.Lock()
	defer s.ikev2Mu.Unlock()
	id = strings.TrimSpace(id)
	outbound := s.ikev2Outbounds[id]
	if outbound == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.ikev2Outbounds, id)
	if err := outbound.Close(); err != nil {
		s.logger.Warn("IKEv2 outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("IKEv2 outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) StartShadowsocksOutbound(request ShadowsocksOutboundRequest) (ssoutbound.Status, error) {
	s.shadowsocksMu.Lock()
	defer s.shadowsocksMu.Unlock()
	id := strings.TrimSpace(request.ID)
	if existing := s.shadowsocksOutbounds[id]; existing != nil {
		if status := existing.Status(); status.Connected {
			return status, nil
		}
		s.runtime.RemoveOutbound(id)
		if err := existing.Close(); err != nil {
			return existing.Status(), fmt.Errorf("close failed Shadowsocks outbound before reconnect: %w", err)
		}
		delete(s.shadowsocksOutbounds, id)
	}
	outbound, err := ssoutbound.New(ssoutbound.Config{ID: request.ID, Host: request.Host, Port: request.Port, Method: request.Method, Password: request.Password}, s.logger)
	if err != nil {
		s.logger.Warn("Shadowsocks outbound configuration rejected", "outbound_id", id, "error", err)
		return ssoutbound.Status{}, err
	}
	if err := outbound.Start(context.Background()); err != nil {
		_ = outbound.Close()
		s.logger.Error("Shadowsocks outbound startup failed", "outbound_id", id, "error", err)
		return ssoutbound.Status{}, err
	}
	if err := s.runtime.RegisterOutbound(outbound.ID(), outbound); err != nil {
		_ = outbound.Close()
		return ssoutbound.Status{}, err
	}
	s.shadowsocksOutbounds[outbound.ID()] = outbound
	status := outbound.Status()
	s.logger.Info("Shadowsocks outbound connected", "outbound_id", outbound.ID(), "endpoint", status.Endpoint, "method", status.Method)
	return status, nil
}

func (s *UIService) GetShadowsocksOutboundStatuses() []ssoutbound.Status {
	s.shadowsocksMu.Lock()
	defer s.shadowsocksMu.Unlock()
	statuses := make([]ssoutbound.Status, 0, len(s.shadowsocksOutbounds))
	for _, outbound := range s.shadowsocksOutbounds {
		statuses = append(statuses, outbound.Status())
	}
	return statuses
}

func (s *UIService) StopShadowsocksOutbound(id string) error {
	s.shadowsocksMu.Lock()
	defer s.shadowsocksMu.Unlock()
	id = strings.TrimSpace(id)
	outbound := s.shadowsocksOutbounds[id]
	if outbound == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.shadowsocksOutbounds, id)
	if err := outbound.Close(); err != nil {
		s.logger.Warn("Shadowsocks outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("Shadowsocks outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) SelectOpenVPNProfile() (string, error) {
	path, err := application.Get().Dialog.OpenFile().
		SetTitle("Select OpenVPN profile").
		AddFilter("OpenVPN profiles", "*.ovpn;*.conf").
		PromptForSingleSelection()
	if err != nil {
		return "", err
	}
	return path, nil
}

func (s *UIService) StartOpenVPNOutbound(request OpenVPNOutboundRequest) (ovpnoutbound.Status, error) {
	s.openVPNMu.Lock()
	defer s.openVPNMu.Unlock()
	id := strings.TrimSpace(request.ID)
	if existing := s.openVPNOutbounds[id]; existing != nil {
		if status := existing.Status(); status.Connected {
			return status, nil
		}
		s.runtime.RemoveOutbound(id)
		if err := existing.Close(); err != nil {
			return existing.Status(), fmt.Errorf("close failed OpenVPN outbound before reconnect: %w", err)
		}
		delete(s.openVPNOutbounds, id)
	}
	outbound, err := ovpnoutbound.New(ovpnoutbound.Config{ID: request.ID, ProfilePath: request.ProfilePath, ProfileText: request.ProfileText, Username: request.Username, Password: request.Password, DNS: request.DNS}, s.logger)
	if err != nil {
		s.logger.Warn("OpenVPN outbound configuration rejected", "outbound_id", id, "error", err)
		return ovpnoutbound.Status{}, err
	}
	if err := outbound.Start(context.Background()); err != nil {
		_ = outbound.Close()
		s.logger.Error("OpenVPN outbound startup failed", "outbound_id", id, "error", err)
		return ovpnoutbound.Status{}, err
	}
	if err := s.runtime.RegisterOutbound(outbound.ID(), outbound); err != nil {
		_ = outbound.Close()
		return ovpnoutbound.Status{}, err
	}
	s.openVPNOutbounds[outbound.ID()] = outbound
	status := outbound.Status()
	s.logger.Info("OpenVPN outbound connected", "outbound_id", outbound.ID(), "endpoint", status.Endpoint, "transport", status.Transport)
	return status, nil
}

func (s *UIService) StopOpenVPNOutbound(id string) error {
	s.openVPNMu.Lock()
	defer s.openVPNMu.Unlock()
	id = strings.TrimSpace(id)
	outbound := s.openVPNOutbounds[id]
	if outbound == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.openVPNOutbounds, id)
	if err := outbound.Close(); err != nil {
		s.logger.Warn("OpenVPN outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("OpenVPN outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) GetOpenVPNOutboundStatuses() []ovpnoutbound.Status {
	s.openVPNMu.Lock()
	defer s.openVPNMu.Unlock()
	statuses := make([]ovpnoutbound.Status, 0, len(s.openVPNOutbounds))
	for _, outbound := range s.openVPNOutbounds {
		statuses = append(statuses, outbound.Status())
	}
	return statuses
}

func (s *UIService) StartWireGuardOutbound(request WireGuardOutboundRequest) (wgoutbound.Status, error) {
	s.wireGuardMu.Lock()
	defer s.wireGuardMu.Unlock()
	id := strings.TrimSpace(request.ID)
	if existing := s.wireGuardPools[id]; existing != nil {
		return existing.Status(), nil
	}
	pool, err := wgoutbound.New(wgoutbound.Config{ID: request.ID, PrivateKey: request.PrivateKey, PeerPublicKey: request.PeerPublicKey, PresharedKey: request.PresharedKey, Endpoint: request.Endpoint, Addresses: request.Addresses, DNS: request.DNS, AllowedIPs: request.AllowedIPs, MTU: request.MTU, PersistentKeepalive: request.PersistentKeepalive}, s.logger)
	if err != nil {
		s.logger.Warn("WireGuard outbound configuration rejected", "outbound_id", id, "error", err)
		return wgoutbound.Status{}, err
	}
	if err := pool.Start(context.Background()); err != nil {
		_ = pool.Close()
		s.logger.Error("WireGuard outbound startup failed", "outbound_id", id, "error", err)
		return wgoutbound.Status{}, err
	}
	if err := s.runtime.RegisterOutbound(pool.ID(), pool); err != nil {
		_ = pool.Close()
		return wgoutbound.Status{}, err
	}
	s.wireGuardPools[pool.ID()] = pool
	s.logger.Info("WireGuard outbound connected", "outbound_id", pool.ID(), "endpoint", request.Endpoint)
	return pool.Status(), nil
}

func (s *UIService) StopWireGuardOutbound(id string) error {
	s.wireGuardMu.Lock()
	defer s.wireGuardMu.Unlock()
	id = strings.TrimSpace(id)
	pool := s.wireGuardPools[id]
	if pool == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.wireGuardPools, id)
	if err := pool.Close(); err != nil {
		s.logger.Warn("WireGuard outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("WireGuard outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) StopOutbound(id string) error {
	s.vlessRealityMu.Lock()
	_, isVLESSReality := s.vlessRealityOutbounds[strings.TrimSpace(id)]
	s.vlessRealityMu.Unlock()
	if isVLESSReality {
		return s.StopVLESSRealityOutbound(id)
	}
	s.ikev2Mu.Lock()
	_, isIKEv2 := s.ikev2Outbounds[strings.TrimSpace(id)]
	s.ikev2Mu.Unlock()
	if isIKEv2 {
		return s.StopIKEv2Outbound(id)
	}
	s.shadowsocksMu.Lock()
	_, isShadowsocks := s.shadowsocksOutbounds[strings.TrimSpace(id)]
	s.shadowsocksMu.Unlock()
	if isShadowsocks {
		return s.StopShadowsocksOutbound(id)
	}
	s.openVPNMu.Lock()
	_, isOpenVPN := s.openVPNOutbounds[strings.TrimSpace(id)]
	s.openVPNMu.Unlock()
	if isOpenVPN {
		return s.StopOpenVPNOutbound(id)
	}
	s.wireGuardMu.Lock()
	_, isWireGuard := s.wireGuardPools[strings.TrimSpace(id)]
	s.wireGuardMu.Unlock()
	if isWireGuard {
		return s.StopWireGuardOutbound(id)
	}
	return s.StopSSHOutbound(id)
}

func (s *UIService) GetWireGuardOutboundStatuses() []wgoutbound.Status {
	s.wireGuardMu.Lock()
	defer s.wireGuardMu.Unlock()
	statuses := make([]wgoutbound.Status, 0, len(s.wireGuardPools))
	for _, outbound := range s.wireGuardPools {
		statuses = append(statuses, outbound.Status())
	}
	return statuses
}

func (s *UIService) StartSSHOutbound(request SSHOutboundRequest) (sshoutbound.Status, error) {
	s.sshMu.Lock()
	defer s.sshMu.Unlock()
	if existing := s.sshPools[strings.TrimSpace(request.ID)]; existing != nil {
		status := existing.Status()
		if status.Connected > 0 {
			s.logger.Info("reusing connected SSH outbound", "outbound_id", existing.ID(), "healthy_connections", status.Connected, "desired_connections", status.Desired)
			return status, nil
		}
		return status, errors.New("SSH outbound is already running but has no healthy connections")
	}
	interval := time.Duration(request.HealthCheckIntervalMillis) * time.Millisecond
	pool, err := sshoutbound.New(sshoutbound.Config{ID: request.ID, Host: request.Host, Port: request.Port, Username: request.Username, AuthMethod: request.AuthMethod, Password: request.Password, PrivateKey: request.PrivateKey, ConcurrentConnections: request.ConcurrentConnections, HealthCheckInterval: interval, Logger: s.logger})
	if err != nil {
		s.logger.Warn("SSH outbound configuration rejected", "outbound_id", request.ID, "error", err)
		return sshoutbound.Status{}, err
	}
	if err = pool.Start(context.Background()); err != nil {
		_ = pool.Close()
		s.logger.Error("SSH outbound startup failed", "outbound_id", request.ID, "error", err)
		return sshoutbound.Status{}, err
	}
	if err = s.runtime.RegisterOutbound(pool.ID(), pool); err != nil {
		_ = pool.Close()
		return sshoutbound.Status{}, err
	}
	s.sshPools[pool.ID()] = pool
	s.logger.Info("SSH outbound connected", "outbound_id", pool.ID(), "healthy_connections", pool.Status().Connected, "desired_connections", pool.Status().Desired)
	return pool.Status(), nil
}

func (s *UIService) StopSSHOutbound(id string) error {
	s.sshMu.Lock()
	defer s.sshMu.Unlock()
	id = strings.TrimSpace(id)
	pool := s.sshPools[id]
	if pool == nil {
		return nil
	}
	s.runtime.RemoveOutbound(id)
	delete(s.sshPools, id)
	if err := pool.Close(); err != nil {
		s.logger.Warn("SSH outbound close failed", "outbound_id", id, "error", err)
		return err
	}
	s.logger.Info("SSH outbound stopped", "outbound_id", id)
	return nil
}

func (s *UIService) GetSSHOutboundStatuses() []sshoutbound.Status {
	s.sshMu.Lock()
	defer s.sshMu.Unlock()
	statuses := make([]sshoutbound.Status, 0, len(s.sshPools))
	for _, pool := range s.sshPools {
		statuses = append(statuses, pool.Status())
	}
	return statuses
}

func (s *UIService) SetHTTPInbound(config proxy.HTTPInboundConfig, enabled bool) (proxy.InboundRuntimeStatus, error) {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if s.proxyInboundID == strings.TrimSpace(config.ID) && (!enabled || (config.Route != "" && config.Route != direct.OutboundID)) {
		if err := s.restoreSystemProxyLocked(); err != nil {
			return proxy.InboundRuntimeStatus{}, fmt.Errorf("restore system proxy before stopping inbound: %w", err)
		}
	}
	status, err := s.runtime.Set(context.Background(), config, enabled)
	if err != nil {
		action := "start"
		if !enabled {
			action = "stop"
		}
		s.logger.Error("HTTP proxy inbound "+action+" failed",
			"inbound_id", strings.TrimSpace(config.ID),
			"address", strings.TrimSpace(config.Address),
			"port", config.Port,
			"error", err,
		)
		return status, err
	}
	if enabled && s.proxyInboundID == strings.TrimSpace(config.ID) {
		if err := s.proxyController.Set(config.Address, config.Port); err != nil {
			s.proxyInboundID = ""
			return proxy.InboundRuntimeStatus{}, fmt.Errorf("update system proxy for changed inbound: %w", err)
		}
	}
	return status, nil
}

// SetTunInbound starts the Layer-3 packet router for a TUN inbound. Stream
// outbounds are adapted through the TCP packet bridge; UDP and other protocols
// require an outbound that implements packet.Outbound directly.
func (s *UIService) SetTunInbound(request TunInboundRequest, enabled bool) error {
	id := strings.TrimSpace(request.ID)
	if id == "" {
		return errors.New("TUN inbound ID is required")
	}
	s.tunMu.Lock()
	defer s.tunMu.Unlock()
	if !enabled {
		if router := s.tunRouters[id]; router != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			err := router.Shutdown(ctx)
			cancel()
			delete(s.tunRouters, id)
			if err != nil {
				return fmt.Errorf("stop TUN packet router: %w", err)
			}
		}
		s.logger.Info("TUN inbound stopped", "inbound_id", id)
		return nil
	}
	if s.tunRouters[id] != nil {
		return nil
	}

	fallbackID := strings.TrimSpace(request.OutboundID)
	if fallbackID == "" || fallbackID == "default-route" {
		fallbackID = direct.OutboundID
	}
	activeRules := make([]rules.Route, 0, len(request.RouteRules))
	for _, candidate := range request.RouteRules {
		if !candidate.Enabled || (candidate.InboundID != "" && candidate.InboundID != id) {
			continue
		}
		activeRules = append(activeRules, candidate)
	}
	selector, err := rules.NewSelector(fallbackID, activeRules, nil)
	if err != nil {
		return fmt.Errorf("configure TUN routes: %w", err)
	}
	packetSelector := tunRouteSelector{inboundID: id, selector: selector}
	outboundIDs := map[string]struct{}{fallbackID: {}}
	for _, route := range activeRules {
		outboundIDs[route.OutboundID] = struct{}{}
	}
	excludedEndpoints := append([]string(nil), request.ExcludedEndpoints...)
	seenEndpoints := make(map[string]struct{}, len(excludedEndpoints))
	for _, endpoint := range excludedEndpoints {
		seenEndpoints[endpoint] = struct{}{}
	}
	for outboundID := range outboundIDs {
		s.sshMu.Lock()
		sshPool := s.sshPools[outboundID]
		host := ""
		if sshPool != nil {
			host = sshPool.TransportHost()
		}
		s.sshMu.Unlock()
		if host == "" {
			continue
		}
		addresses, lookupErr := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
		if lookupErr != nil {
			s.logger.Warn("could not resolve SSH endpoint for TUN route-loop bypass; use the excluded endpoint field", "outbound_id", outboundID, "host", host, "error", lookupErr)
			continue
		}
		for _, address := range addresses {
			endpoint := address.String()
			if _, exists := seenEndpoints[endpoint]; exists {
				continue
			}
			seenEndpoints[endpoint] = struct{}{}
			excludedEndpoints = append(excludedEndpoints, endpoint)
		}
	}
	ids := make([]string, 0, len(outboundIDs))
	for outboundID := range outboundIDs {
		ids = append(ids, outboundID)
	}
	outbounds := make([]packet.Outbound, 0, len(ids))
	for _, outboundID := range ids {
		stream := routing.StreamOutbound(direct.New())
		if outboundID != direct.OutboundID {
			registered := s.runtime.ResolveOutbound(outboundID)
			if registered == nil {
				return fmt.Errorf("TUN route references outbound %q which is not connected", outboundID)
			}
			stream = borrowedStreamOutbound{outbound: registered}
		}
		bridge, bridgeErr := streambridge.New(streambridge.Config{ID: outboundID, MTU: request.MTU}, stream, s.logger)
		if bridgeErr != nil {
			return fmt.Errorf("configure packet bridge for outbound %q: %w", outboundID, bridgeErr)
		}
		outbounds = append(outbounds, bridge)
	}
	inbound, err := tunInbound.New(tunInbound.Config{ID: id, Name: request.InterfaceName, MTU: request.MTU, Addresses: request.Addresses, Routes: request.Routes, ExcludedEndpoints: excludedEndpoints}, s.logger)
	if err != nil {
		return fmt.Errorf("create TUN inbound: %w", err)
	}
	packetRouter, err := packet.NewRouter(packet.RouterConfig{Inbound: inbound, Outbounds: outbounds, Selector: packetSelector}, s.logger)
	if err != nil {
		_ = inbound.Close()
		return fmt.Errorf("configure TUN packet router: %w", err)
	}
	if err = packetRouter.Start(context.Background()); err != nil {
		return fmt.Errorf("start TUN packet router: %w", err)
	}
	s.tunRouters[id] = packetRouter
	s.logger.Info("TUN packet router started", "inbound_id", id, "outbound_count", len(outbounds))
	return nil
}

type tunRouteSelector struct {
	inboundID string
	selector  *rules.Selector
}

// borrowedStreamOutbound lets a packet bridge use a UI-managed outbound
// without taking ownership of its startup or shutdown lifecycle.
type borrowedStreamOutbound struct{ outbound routing.StreamOutbound }

func (o borrowedStreamOutbound) ID() string                { return o.outbound.ID() }
func (borrowedStreamOutbound) Start(context.Context) error { return nil }
func (borrowedStreamOutbound) Close() error                { return nil }
func (o borrowedStreamOutbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	return o.outbound.Dial(ctx, request)
}

func (s tunRouteSelector) Select(ctx context.Context, metadata packet.Metadata) (string, error) {
	decision, err := s.selector.Select(ctx, routing.RouteContext{
		InboundID:   s.inboundID,
		Destination: routing.Destination{Network: "tcp", Host: metadata.Destination.String()},
	})
	return decision.OutboundID, err
}

func (s *UIService) SetSystemProxy(config proxy.HTTPInboundConfig) (SystemProxyStatus, error) {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	config.ID = strings.TrimSpace(config.ID)
	if config.ID == "" {
		return SystemProxyStatus{}, errors.New("inbound ID is required")
	}
	if _, err := s.runtime.Set(context.Background(), config, true); err != nil {
		return SystemProxyStatus{}, err
	}
	if err := s.proxyController.Set(config.Address, config.Port); err != nil {
		s.proxyInboundID = ""
		s.logger.Error("could not set system proxy", "inbound_id", config.ID, "error", err)
		return SystemProxyStatus{}, err
	}
	s.proxyInboundID = config.ID
	s.logger.Info("system proxy set", "inbound_id", config.ID, "address", config.Address, "port", config.Port)
	return SystemProxyStatus{Enabled: true, InboundID: config.ID}, nil
}

func (s *UIService) GetSystemProxyStatus() SystemProxyStatus {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	return SystemProxyStatus{Enabled: s.proxyInboundID != "", InboundID: s.proxyInboundID}
}

func (s *UIService) RestoreSystemProxy() (SystemProxyStatus, error) {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if err := s.restoreSystemProxyLocked(); err != nil {
		return SystemProxyStatus{Enabled: s.proxyInboundID != "", InboundID: s.proxyInboundID}, err
	}
	s.logger.Info("system proxy restored")
	return SystemProxyStatus{}, nil
}

func (s *UIService) restoreSystemProxyLocked() error {
	if err := s.proxyController.Restore(); err != nil {
		s.logger.Error("could not restore original system proxy settings", "error", err)
		return err
	}
	s.proxyInboundID = ""
	return nil
}

func (s *UIService) GetTrafficConnections() []routing.ConnectionSnapshot {
	return s.runtime.Traffic()
}

// GetTrafficProcessInfo resolves and caches the local process owning the client
// side of a monitored inbound connection. The OS socket table is queried only
// when the frontend requests process details for that connection.
func (s *UIService) GetTrafficProcessInfo(connectionID string) (trafficprocess.Info, error) {
	items := s.runtime.Traffic()
	var connection *routing.ConnectionSnapshot
	for _, item := range items {
		if item.ID == connectionID {
			copy := item
			connection = &copy
			break
		}
	}
	if connection == nil {
		return trafficprocess.Info{}, errors.New("traffic connection is no longer available")
	}
	cacheKey := connection.ID + "\x00" + connection.Source + "\x00" + connection.Local
	s.processMu.Lock()
	defer s.processMu.Unlock()
	liveIDs := make(map[string]struct{}, len(items))
	for _, item := range items {
		liveIDs[item.ID] = struct{}{}
	}
	for key := range s.processCache {
		id := strings.SplitN(key, "\x00", 2)[0]
		if _, live := liveIDs[id]; !live {
			delete(s.processCache, key)
		}
	}
	if cached, ok := s.processCache[cacheKey]; ok {
		return cached, nil
	}
	info, err := trafficprocess.Lookup(context.Background(), connection.Source, connection.Local)
	if err != nil {
		s.logger.Debug("traffic process lookup failed", "connection_id", connection.ID, "error", err)
		return info, err
	}
	s.processCache[cacheKey] = info
	return info, nil
}

func (s *UIService) GetTrafficSettings() proxy.TrafficSettings {
	return s.runtime.TrafficSettings()
}

func (s *UIService) GetTrafficMetrics() proxy.TrafficMetrics {
	return s.runtime.TrafficMetrics()
}

func (s *UIService) ResetTrafficMetrics() proxy.TrafficMetrics {
	metrics := s.runtime.ResetTrafficMetrics()
	s.logger.Info("overall traffic totals reset")
	return metrics
}

func (s *UIService) SetTrafficCapacity(capacity int) proxy.TrafficSettings {
	settings := s.runtime.SetTrafficCapacity(capacity)
	s.logger.Info("traffic history capacity changed", "capacity", settings.Capacity)
	return settings
}

func (s *UIService) close() {
	s.proxyMu.Lock()
	if err := s.restoreSystemProxyLocked(); err != nil {
		s.logger.Error("system proxy cleanup failed during shutdown", "error", err)
	}
	s.proxyMu.Unlock()
	s.tunMu.Lock()
	for id, router := range s.tunRouters {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if err := router.Shutdown(ctx); err != nil {
			s.logger.Warn("TUN packet router shutdown failed", "inbound_id", id, "error", err)
		}
		cancel()
		delete(s.tunRouters, id)
	}
	s.tunMu.Unlock()
	s.runtime.Close()
	s.sshMu.Lock()
	for id, pool := range s.sshPools {
		s.runtime.RemoveOutbound(id)
		if err := pool.Close(); err != nil {
			s.logger.Warn("SSH outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.sshPools = make(map[string]*sshoutbound.Pool)
	s.sshMu.Unlock()
	s.wireGuardMu.Lock()
	for id, outbound := range s.wireGuardPools {
		s.runtime.RemoveOutbound(id)
		if err := outbound.Close(); err != nil {
			s.logger.Warn("WireGuard outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.wireGuardPools = make(map[string]*wgoutbound.Outbound)
	s.wireGuardMu.Unlock()
	s.openVPNMu.Lock()
	for id, outbound := range s.openVPNOutbounds {
		s.runtime.RemoveOutbound(id)
		if err := outbound.Close(); err != nil {
			s.logger.Warn("OpenVPN outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.openVPNOutbounds = make(map[string]*ovpnoutbound.Outbound)
	s.openVPNMu.Unlock()
	s.shadowsocksMu.Lock()
	for id, outbound := range s.shadowsocksOutbounds {
		s.runtime.RemoveOutbound(id)
		if err := outbound.Close(); err != nil {
			s.logger.Warn("Shadowsocks outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.shadowsocksOutbounds = make(map[string]*ssoutbound.Outbound)
	s.shadowsocksMu.Unlock()
	s.ikev2Mu.Lock()
	for id, outbound := range s.ikev2Outbounds {
		s.runtime.RemoveOutbound(id)
		if err := outbound.Close(); err != nil {
			s.logger.Warn("IKEv2 outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.ikev2Outbounds = make(map[string]*ikev2outbound.Outbound)
	s.ikev2Mu.Unlock()
	s.vlessRealityMu.Lock()
	for id, outbound := range s.vlessRealityOutbounds {
		s.runtime.RemoveOutbound(id)
		if err := outbound.Close(); err != nil {
			s.logger.Warn("VLESS/REALITY outbound shutdown failed", "outbound_id", id, "error", err)
		}
	}
	s.vlessRealityOutbounds = make(map[string]*vlessrealityoutbound.Outbound)
	s.vlessRealityMu.Unlock()
}

func (s *UIService) GetState() TunnelSnapshot {
	return s.app.Snapshot()
}

func (s *UIService) Connect(config TunnelConfig) TunnelSnapshot {
	return s.app.Start(context.Background(), config)
}

func (s *UIService) Disconnect() TunnelSnapshot {
	return s.app.Stop(context.Background())
}

func (s *UIService) GetLogs(afterID uint64) []LogEntry {
	return s.logbuf.Get(afterID)
}

func (s *UIService) ClearLogs() {
	s.logbuf.Clear()
	s.logger.Info("application logs cleared")
}

func (s *UIService) GetLogSettings() LogSettings {
	return s.logbuf.Settings()
}

func (s *UIService) SetLogCapacity(capacity int) LogSettings {
	settings := s.logbuf.SetCapacity(capacity)
	s.logger.Info("log retention capacity changed", "capacity", settings.Capacity)
	return settings
}

func (s *UIService) GetRunAtStartup() (bool, error) {
	return startup.Enabled()
}

func (s *UIService) SetRunAtStartup(enabled bool) (bool, error) {
	if err := startup.SetEnabled(enabled); err != nil {
		s.logger.Error("application startup preference update failed", "enabled", enabled, "error", err)
		return false, err
	}
	s.logger.Info("application startup preference changed", "enabled", enabled)
	return enabled, nil
}

func (s *UIService) SetTrayEnabled(enabled bool) bool {
	s.trayPreferenceMu.RLock()
	apply := s.applyTrayPreference
	s.trayPreferenceMu.RUnlock()
	if apply != nil {
		apply(enabled)
	}
	s.logger.Info("system tray preference changed", "enabled", enabled)
	return enabled
}

// LogUIEvent records a known frontend action without accepting arbitrary user
// values, which could accidentally include credentials or other sensitive data.
func (s *UIService) LogUIEvent(event string) {
	messages := map[string]string{
		"inbound_created":           "inbound configuration created",
		"inbound_updated":           "inbound configuration updated",
		"inbound_deleted":           "inbound configuration deleted",
		"inbound_enabled":           "inbound configuration enabled",
		"inbound_disabled":          "inbound configuration disabled",
		"inbound_route_changed":     "inbound route selection changed",
		"outbound_created":          "outbound configuration created",
		"outbound_updated":          "outbound configuration updated",
		"outbound_deleted":          "outbound configuration deleted",
		"route_created":             "route configuration created",
		"route_deleted":             "route configuration deleted",
		"route_enabled":             "route configuration enabled",
		"route_disabled":            "route configuration disabled",
		"dns_server_created":        "DNS server configuration created",
		"dns_server_updated":        "DNS server configuration updated",
		"dns_server_deleted":        "DNS server configuration deleted",
		"dns_server_enabled":        "DNS server configuration enabled",
		"dns_server_disabled":       "DNS server configuration disabled",
		"system_proxy_set":          "system proxy assigned to inbound",
		"system_proxy_restored":     "original system proxy restored",
		"inbound_proxy_copied":      "inbound proxy endpoint copied to clipboard",
		"inbound_proxy_copy_failed": "inbound proxy endpoint clipboard copy failed",
	}
	if message, ok := messages[event]; ok {
		s.logger.Info(message)
	}
}
