package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	sshoutbound "vpn_client/outbound/ssh"
	"vpn_client/proxy"
	"vpn_client/proxy/systemproxy"
	"vpn_client/routing"
	"vpn_client/routing/direct"
)

// UIService exposes the tunnel lifecycle to the Wails frontend.
// Keep methods here small; tunnel behavior belongs in App and TunnelProvider.
type UIService struct {
	app             *App
	logbuf          *LogBuffer
	logger          *slog.Logger
	runtime         *proxy.InboundRuntime
	proxyMu         sync.Mutex
	proxyController systemproxy.Controller
	proxyInboundID  string
	sshMu           sync.Mutex
	sshPools        map[string]*sshoutbound.Pool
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

type SystemProxyStatus struct {
	Enabled   bool   `json:"enabled"`
	InboundID string `json:"inboundId"`
}

func NewUIService(app *App, logbuf *LogBuffer, logger *slog.Logger) *UIService {
	return &UIService{app: app, logbuf: logbuf, logger: logger, runtime: proxy.NewInboundRuntime(logger), proxyController: systemproxy.NewController(), sshPools: make(map[string]*sshoutbound.Pool)}
}

func (s *UIService) StartSSHOutbound(request SSHOutboundRequest) (sshoutbound.Status, error) {
	s.sshMu.Lock()
	defer s.sshMu.Unlock()
	if existing := s.sshPools[strings.TrimSpace(request.ID)]; existing != nil {
		return existing.Status(), errors.New("SSH outbound is already connected")
	}
	interval := time.Duration(request.HealthCheckIntervalMillis) * time.Millisecond
	pool, err := sshoutbound.New(sshoutbound.Config{ID: request.ID, Host: request.Host, Port: request.Port, Username: request.Username, AuthMethod: request.AuthMethod, Password: request.Password, PrivateKey: request.PrivateKey, ConcurrentConnections: request.ConcurrentConnections, HealthCheckInterval: interval})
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

func (s *UIService) GetTrafficSettings() proxy.TrafficSettings {
	return s.runtime.TrafficSettings()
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

// LogUIEvent records a known frontend action without accepting arbitrary user
// values, which could accidentally include credentials or other sensitive data.
func (s *UIService) LogUIEvent(event string) {
	messages := map[string]string{
		"inbound_created":           "inbound configuration created",
		"inbound_deleted":           "inbound configuration deleted",
		"inbound_enabled":           "inbound configuration enabled",
		"inbound_disabled":          "inbound configuration disabled",
		"inbound_route_changed":     "inbound route selection changed",
		"outbound_created":          "outbound configuration created",
		"outbound_deleted":          "outbound configuration deleted",
		"system_proxy_set":          "system proxy assigned to inbound",
		"system_proxy_restored":     "original system proxy restored",
		"inbound_proxy_copied":      "inbound proxy endpoint copied to clipboard",
		"inbound_proxy_copy_failed": "inbound proxy endpoint clipboard copy failed",
	}
	if message, ok := messages[event]; ok {
		s.logger.Info(message)
	}
}
