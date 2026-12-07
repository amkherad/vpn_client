package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
)

type TunnelState string

const (
	StateIdle          TunnelState = "idle"
	StateConnecting    TunnelState = "connecting"
	StateConnected     TunnelState = "connected"
	StateDisconnecting TunnelState = "disconnecting"
	StateFailed        TunnelState = "failed"
)

type AuthMethod string

const (
	AuthPassword AuthMethod = "password"
	AuthKey      AuthMethod = "private_key"
)

// TunnelConfig contains transient credentials. Implementations must not persist secrets.
type TunnelConfig struct {
	Host       string     `json:"host"`
	Port       string     `json:"port"`
	Username   string     `json:"username"`
	AuthMethod AuthMethod `json:"auth_method"`
	Password   string     `json:"password,omitempty"`
	PrivateKey string     `json:"private_key,omitempty"`
}

type TunnelSnapshot struct {
	State          TunnelState `json:"state"`
	Message        string      `json:"message"`
	ProxyAddress   string      `json:"proxy_address,omitempty"`
	Implementation string      `json:"implementation"`
}

// TunnelProvider is the transport boundary. A future SSH implementation owns SSH
// setup and local forwarding; platform-specific details belong behind this interface.
type TunnelProvider interface {
	Connect(context.Context, TunnelConfig) (proxyAddress string, err error)
	Disconnect(context.Context) error
}

type App struct {
	mu       sync.Mutex
	provider TunnelProvider
	logger   *slog.Logger
	snapshot TunnelSnapshot
}

func NewApp(provider TunnelProvider, logger *slog.Logger) *App {
	return &App{
		provider: provider,
		logger:   logger,
		snapshot: TunnelSnapshot{State: StateIdle, Message: "Enter SSH details to prepare a tunnel.", Implementation: "SSH and HTTP proxy are not implemented yet."},
	}
}

func (a *App) Snapshot() TunnelSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.snapshot
}

func (a *App) Start(ctx context.Context, cfg TunnelConfig) TunnelSnapshot {
	a.logger.Info("tunnel connection requested")
	a.mu.Lock()
	if a.snapshot.State == StateConnecting || a.snapshot.State == StateConnected || a.snapshot.State == StateDisconnecting {
		a.mu.Unlock()
		return a.Snapshot()
	}
	a.snapshot = TunnelSnapshot{State: StateConnecting, Message: "Preparing SSH tunnel...", Implementation: "SSH and HTTP proxy are not implemented yet."}
	a.mu.Unlock()

	address, err := a.provider.Connect(ctx, cfg)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.logger.Error("tunnel connection failed", "error", err)
		a.snapshot = TunnelSnapshot{State: StateFailed, Message: err.Error(), Implementation: "SSH and HTTP proxy are not implemented yet."}
	} else {
		a.logger.Info("tunnel connected", "proxy_address", address)
		a.snapshot = TunnelSnapshot{State: StateConnected, Message: "Tunnel connected.", ProxyAddress: address, Implementation: "SSH and HTTP proxy are not implemented yet."}
	}
	return a.snapshot
}

func (a *App) Stop(ctx context.Context) TunnelSnapshot {
	a.logger.Info("tunnel disconnect requested")
	a.mu.Lock()
	if a.snapshot.State == StateIdle {
		defer a.mu.Unlock()
		return a.snapshot
	}
	a.snapshot = TunnelSnapshot{State: StateDisconnecting, Message: "Stopping tunnel...", Implementation: "SSH and HTTP proxy are not implemented yet."}
	a.mu.Unlock()

	err := a.provider.Disconnect(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.logger.Error("tunnel disconnect failed", "error", err)
		a.snapshot = TunnelSnapshot{State: StateFailed, Message: err.Error(), Implementation: "SSH and HTTP proxy are not implemented yet."}
	} else {
		a.logger.Info("tunnel disconnected")
		a.snapshot = TunnelSnapshot{State: StateIdle, Message: "Tunnel stopped.", Implementation: "SSH and HTTP proxy are not implemented yet."}
	}
	return a.snapshot
}

type UnavailableTunnelProvider struct{}

func NewUnavailableTunnelProvider() TunnelProvider { return UnavailableTunnelProvider{} }

func (UnavailableTunnelProvider) Connect(context.Context, TunnelConfig) (string, error) {
	return "", errors.New("SSH tunneling and local HTTP proxy are not implemented yet")
}

func (UnavailableTunnelProvider) Disconnect(context.Context) error { return nil }
