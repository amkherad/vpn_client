package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"vpn_client/routing"
	"vpn_client/routing/direct"
	"vpn_client/routing/httpconnect"
	"vpn_client/routing/rules"
)

type HTTPInboundConfig struct {
	ID      string        `json:"id"`
	Address string        `json:"address"`
	Port    uint16        `json:"port"`
	Route   string        `json:"route"`
	Routes  []rules.Route `json:"routes,omitempty"`
}

type InboundRuntimeStatus struct {
	Listening bool   `json:"listening"`
	Address   string `json:"address"`
}

type runningInbound struct {
	address string
	route   string
	routes  []rules.Route
	router  *routing.Router
}

// InboundRuntime owns active HTTP CONNECT listeners configured by the UI.
type InboundRuntime struct {
	mu              sync.Mutex
	active          map[string]runningInbound
	outbounds       map[string]routing.StreamOutbound
	logger          *slog.Logger
	closed          bool
	trafficMu       sync.RWMutex
	traffic         map[string]routing.ConnectionSnapshot
	trafficCapacity int
	trafficOverall  TrafficCounter
	trafficInbound  map[string]TrafficCounter
	trafficOutbound map[string]TrafficCounter
	trafficActive   map[string]routing.ConnectionSnapshot
}

const (
	DefaultTrafficCapacity = 2000
	MinTrafficCapacity     = 100
	MaxTrafficCapacity     = 10000
)

type TrafficSettings struct {
	Capacity int `json:"capacity"`
	Count    int `json:"count"`
}

type TrafficCounter struct {
	UploadBytes   uint64 `json:"uploadBytes"`
	DownloadBytes uint64 `json:"downloadBytes"`
}

type ComponentTraffic struct {
	ID string `json:"id"`
	TrafficCounter
}

type TrafficMetrics struct {
	Overall   TrafficCounter     `json:"overall"`
	Session   TrafficCounter     `json:"session"`
	Inbounds  []ComponentTraffic `json:"inbounds"`
	Outbounds []ComponentTraffic `json:"outbounds"`
}

func NewInboundRuntime(logger *slog.Logger) *InboundRuntime {
	if logger == nil {
		logger = slog.Default()
	}
	return &InboundRuntime{active: make(map[string]runningInbound), outbounds: make(map[string]routing.StreamOutbound), traffic: make(map[string]routing.ConnectionSnapshot), trafficCapacity: DefaultTrafficCapacity, trafficInbound: make(map[string]TrafficCounter), trafficOutbound: make(map[string]TrafficCounter), trafficActive: make(map[string]routing.ConnectionSnapshot), logger: logger.With("component", "http_proxy")}
}

func (m *InboundRuntime) TrafficMetrics() TrafficMetrics {
	m.trafficMu.RLock()
	defer m.trafficMu.RUnlock()
	result := TrafficMetrics{Overall: m.trafficOverall, Inbounds: countersToSlice(m.trafficInbound), Outbounds: countersToSlice(m.trafficOutbound)}
	for _, item := range m.trafficActive {
		result.Session.UploadBytes += item.UploadBytes
		result.Session.DownloadBytes += item.DownloadBytes
	}
	return result
}

func (m *InboundRuntime) ResetTrafficMetrics() TrafficMetrics {
	m.trafficMu.Lock()
	m.trafficOverall = TrafficCounter{}
	m.trafficInbound = make(map[string]TrafficCounter)
	m.trafficOutbound = make(map[string]TrafficCounter)
	m.trafficMu.Unlock()
	return m.TrafficMetrics()
}

func countersToSlice(values map[string]TrafficCounter) []ComponentTraffic {
	items := make([]ComponentTraffic, 0, len(values))
	for id, value := range values {
		items = append(items, ComponentTraffic{ID: id, TrafficCounter: value})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}

// RegisterOutbound makes an independently managed outbound available to all
// inbound routers. Registration does not transfer lifecycle ownership.
func (m *InboundRuntime) RegisterOutbound(id string, outbound routing.StreamOutbound) error {
	id = strings.TrimSpace(id)
	if id == "" || outbound == nil || outbound.ID() != id {
		return errors.New("outbound ID and implementation must match")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("inbound runtime is shut down")
	}
	m.outbounds[id] = outbound
	return nil
}

func (m *InboundRuntime) RemoveOutbound(id string) {
	m.mu.Lock()
	delete(m.outbounds, id)
	m.mu.Unlock()
}

// ResolveOutbound returns the currently registered stream outbound. The
// packet bridge uses this lookup to adapt packet flows without owning the
// outbound's lifecycle.
func (m *InboundRuntime) ResolveOutbound(id string) routing.StreamOutbound {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.outbounds[id]
}

type managedOutbound struct {
	id      string
	runtime *InboundRuntime
}

func (o *managedOutbound) ID() string                  { return o.id }
func (o *managedOutbound) Start(context.Context) error { return nil }
func (o *managedOutbound) Close() error                { return nil }
func (o *managedOutbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	o.runtime.mu.Lock()
	outbound := o.runtime.outbounds[o.id]
	o.runtime.mu.Unlock()
	if outbound == nil {
		return nil, fmt.Errorf("outbound %q is not connected", o.id)
	}
	return outbound.Dial(ctx, request)
}

func (m *InboundRuntime) TrafficSettings() TrafficSettings {
	m.trafficMu.RLock()
	defer m.trafficMu.RUnlock()
	return TrafficSettings{Capacity: m.trafficCapacity, Count: len(m.traffic)}
}

func (m *InboundRuntime) SetTrafficCapacity(capacity int) TrafficSettings {
	if capacity < MinTrafficCapacity {
		capacity = MinTrafficCapacity
	}
	if capacity > MaxTrafficCapacity {
		capacity = MaxTrafficCapacity
	}
	m.trafficMu.Lock()
	m.trafficCapacity = capacity
	for len(m.traffic) > capacity {
		var oldestID string
		var oldest time.Time
		for id, entry := range m.traffic {
			lastActivity := entry.UpdatedAt
			if lastActivity.IsZero() {
				lastActivity = entry.StartedAt
			}
			if oldestID == "" || lastActivity.Before(oldest) {
				oldestID, oldest = id, lastActivity
			}
		}
		delete(m.traffic, oldestID)
	}
	settings := TrafficSettings{Capacity: capacity, Count: len(m.traffic)}
	m.trafficMu.Unlock()
	return settings
}

func (m *InboundRuntime) Traffic() []routing.ConnectionSnapshot {
	m.trafficMu.RLock()
	items := make([]routing.ConnectionSnapshot, 0, len(m.traffic))
	for _, item := range m.traffic {
		items = append(items, item)
	}
	m.trafficMu.RUnlock()
	sort.Slice(items, func(i, j int) bool {
		left, right := items[i].UpdatedAt, items[j].UpdatedAt
		if left.IsZero() {
			left = items[i].StartedAt
		}
		if right.IsZero() {
			right = items[j].StartedAt
		}
		return left.After(right)
	})
	return items
}

func (m *InboundRuntime) observeTraffic(item routing.ConnectionSnapshot) {
	m.trafficMu.Lock()
	_, alreadyRecorded := m.traffic[item.ID]
	previous, existed := m.trafficActive[item.ID]
	if item.UploadBytes >= previous.UploadBytes && existed {
		delta := item.UploadBytes - previous.UploadBytes
		m.trafficOverall.UploadBytes += delta
		inboundID := strings.TrimPrefix(item.InboundID, "http-connect:")
		if inboundID != "" {
			value := m.trafficInbound[inboundID]
			value.UploadBytes += delta
			m.trafficInbound[inboundID] = value
		}
	}
	if item.DownloadBytes >= previous.DownloadBytes && existed {
		delta := item.DownloadBytes - previous.DownloadBytes
		m.trafficOverall.DownloadBytes += delta
		inboundID := strings.TrimPrefix(item.InboundID, "http-connect:")
		if inboundID != "" {
			value := m.trafficInbound[inboundID]
			value.DownloadBytes += delta
			m.trafficInbound[inboundID] = value
		}
		if item.OutboundID != "" {
			value := m.trafficOutbound[item.OutboundID]
			value.DownloadBytes += delta
			m.trafficOutbound[item.OutboundID] = value
		}
	}
	if item.UploadBytes > previous.UploadBytes && existed && item.OutboundID != "" {
		value := m.trafficOutbound[item.OutboundID]
		value.UploadBytes += item.UploadBytes - previous.UploadBytes
		m.trafficOutbound[item.OutboundID] = value
	}
	if item.State == "closed" || item.State == "failed" {
		delete(m.trafficActive, item.ID)
	} else {
		m.trafficActive[item.ID] = item
	}
	m.traffic[item.ID] = item
	if !alreadyRecorded && len(m.traffic) > m.trafficCapacity {
		var oldestID string
		var oldest time.Time
		for id, entry := range m.traffic {
			lastActivity := entry.UpdatedAt
			if lastActivity.IsZero() {
				lastActivity = entry.StartedAt
			}
			if oldestID == "" || lastActivity.Before(oldest) {
				oldestID, oldest = id, lastActivity
			}
		}
		if oldestID != "" {
			delete(m.traffic, oldestID)
		}
	}
	m.trafficMu.Unlock()
}

func (m *InboundRuntime) Set(ctx context.Context, config HTTPInboundConfig, enabled bool) (InboundRuntimeStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	config.ID = strings.TrimSpace(config.ID)
	if config.ID == "" {
		return InboundRuntimeStatus{}, errors.New("inbound ID is required")
	}
	address := net.JoinHostPort(strings.TrimSpace(config.Address), fmt.Sprint(config.Port))
	if strings.TrimSpace(config.Address) == "" || config.Port == 0 {
		return InboundRuntimeStatus{}, errors.New("inbound binding address and port are required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return InboundRuntimeStatus{}, errors.New("inbound runtime is shut down")
	}
	current, exists := m.active[config.ID]
	if !enabled {
		if exists {
			if err := shutdownRouter(ctx, current.router); err != nil {
				return InboundRuntimeStatus{}, err
			}
			delete(m.active, config.ID)
		}
		m.logger.Info("HTTP proxy listener stopped", "inbound_id", config.ID)
		return InboundRuntimeStatus{Address: address}, nil
	}
	route := config.Route
	if route == "" || route == "default-route" {
		route = direct.OutboundID
	}
	if exists && current.address == address && current.route == route && reflect.DeepEqual(current.routes, config.Routes) {
		return InboundRuntimeStatus{Listening: true, Address: address}, nil
	}
	if exists {
		if err := shutdownRouter(ctx, current.router); err != nil {
			return InboundRuntimeStatus{}, fmt.Errorf("stop previous HTTP proxy listener: %w", err)
		}
		delete(m.active, config.ID)
	}

	inbound := httpconnect.New("http-connect:"+config.ID, address)
	outbounds := []routing.StreamOutbound{direct.New()}
	selectorID := direct.OutboundID
	seenOutbounds := map[string]struct{}{direct.OutboundID: {}}
	addManagedOutbound := func(id string) {
		if id == "" || id == direct.OutboundID {
			return
		}
		if _, exists := seenOutbounds[id]; exists {
			return
		}
		seenOutbounds[id] = struct{}{}
		outbounds = append(outbounds, &managedOutbound{id: id, runtime: m})
	}
	var selector routing.RouteSelector
	if len(config.Routes) == 0 {
		if route != direct.OutboundID {
			addManagedOutbound(route)
			selectorID = route
		}
		selector = routing.FixedRouteSelector{OutboundID: selectorID}
	} else {
		compiledRoutes := make([]rules.Route, len(config.Routes))
		for index, candidate := range config.Routes {
			compiledRoutes[index] = candidate
			if candidate.InboundID != "" && candidate.InboundID == config.ID {
				compiledRoutes[index].InboundID = inbound.ID()
			}
			addManagedOutbound(candidate.OutboundID)
		}
		routeSelector, err := rules.NewSelectorWithLogger(direct.OutboundID, compiledRoutes, nil, m.logger)
		if err != nil {
			m.logger.Error("HTTP proxy route configuration failed: "+err.Error(), "inbound_id", config.ID, "error", err)
			return InboundRuntimeStatus{}, err
		}
		selector = routeSelector
	}
	router, err := routing.NewRouter(routing.RouterConfig{
		Inbound:         inbound,
		Outbounds:       outbounds,
		Selector:        selector,
		ShutdownTimeout: 5 * time.Second,
		OnConnection:    m.observeTraffic,
	}, m.logger)
	if err != nil {
		m.logger.Error("HTTP proxy listener configuration failed: "+err.Error(), "inbound_id", config.ID, "address", address, "error", err)
		return InboundRuntimeStatus{}, err
	}
	m.logger.Info("starting HTTP proxy listener", "inbound_id", config.ID, "address", address, "route", selectorID)
	if err := router.Start(ctx); err != nil {
		m.logger.Error("HTTP proxy listener startup failed: "+err.Error(), "inbound_id", config.ID, "address", address, "route", selectorID, "error", err)
		return InboundRuntimeStatus{}, fmt.Errorf("start HTTP proxy listener: %w", err)
	}
	m.active[config.ID] = runningInbound{address: address, route: route, routes: append([]rules.Route(nil), config.Routes...), router: router}
	m.logger.Info("HTTP proxy listener started", "inbound_id", config.ID, "address", address, "route", selectorID)
	return InboundRuntimeStatus{Listening: true, Address: address}, nil
}

func (m *InboundRuntime) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	active := m.active
	m.active = make(map[string]runningInbound)
	m.mu.Unlock()
	for id, item := range active {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		if err := shutdownRouter(ctx, item.router); err != nil {
			m.logger.Warn("HTTP proxy listener shutdown failed", "inbound_id", id, "error", err)
		}
		cancel()
	}
}

func shutdownRouter(ctx context.Context, router *routing.Router) error {
	err := router.Shutdown(ctx)
	// Router shutdown force-closes sessions that outlive its internal grace
	// period. That is a completed stop when the caller's own context is still
	// valid; only report shutdown as failed when the caller canceled the request
	// or another shutdown error occurred.
	if errors.Is(err, routing.ErrGracefulShutdownDeadline) && (ctx == nil || ctx.Err() == nil) {
		return nil
	}
	return err
}
