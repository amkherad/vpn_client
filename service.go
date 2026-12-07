package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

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
}

type SystemProxyStatus struct {
	Enabled   bool   `json:"enabled"`
	InboundID string `json:"inboundId"`
}

func NewUIService(app *App, logbuf *LogBuffer, logger *slog.Logger) *UIService {
	return &UIService{app: app, logbuf: logbuf, logger: logger, runtime: proxy.NewInboundRuntime(logger), proxyController: systemproxy.NewController()}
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
