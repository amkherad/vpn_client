// Package routing contains transport-neutral stream routing primitives.
// Packet-oriented devices such as TUN/TAP deliberately use separate interfaces
// and are not represented by net.Conn here.
package routing

import (
	"context"
	"net"
	"time"
)

type Plugin interface {
	ID() string
	Close() error
}

type StreamHandler func(ctx context.Context, conn InboundConnection)

type StreamInbound interface {
	Plugin
	Start(ctx context.Context, handler StreamHandler) error
}

type InboundConnection interface {
	net.Conn
	Destination() Destination
	Metadata() ConnectionMetadata
	Accept(ctx context.Context) error
	Reject(ctx context.Context, reason Rejection) error
}

type StreamOutbound interface {
	Plugin
	Start(ctx context.Context) error
	Dial(ctx context.Context, request DialRequest) (net.Conn, error)
}

type Destination struct {
	Network string `json:"network"`
	Host    string `json:"host"`
	Port    uint16 `json:"port"`
}

type ConnectionMetadata struct {
	Source     net.Addr
	Local      net.Addr
	AcceptedAt time.Time
	Tags       map[string]string
}

type DialRequest struct {
	Destination Destination
	Metadata    ConnectionMetadata
}

type Rejection struct {
	Code    string
	Message string
}

type RouteSelector interface {
	Select(ctx context.Context, route RouteContext) (RouteDecision, error)
}

type RouteContext struct {
	InboundID   string
	Destination Destination
	Metadata    ConnectionMetadata
}

type RouteDecision struct {
	OutboundID string
}

// ConnectionSnapshot describes one stream session for monitoring surfaces.
// Addresses are strings so snapshots remain safe to serialize across UI bindings.
type ConnectionSnapshot struct {
	ID            string      `json:"id"`
	Type          string      `json:"type"`
	Identifier    string      `json:"identifier"`
	InboundID     string      `json:"inboundId"`
	OutboundID    string      `json:"outboundId"`
	Route         string      `json:"route"`
	Destination   Destination `json:"destination"`
	Source        string      `json:"source"`
	Local         string      `json:"local"`
	State         string      `json:"state"`
	UploadBytes   uint64      `json:"uploadBytes"`
	DownloadBytes uint64      `json:"downloadBytes"`
	StartedAt     time.Time   `json:"startedAt"`
	UpdatedAt     time.Time   `json:"updatedAt"`
	Error         string      `json:"error"`
}

type ConnectionObserver func(ConnectionSnapshot)

type FixedRouteSelector struct {
	OutboundID string
}

func (s FixedRouteSelector) Select(context.Context, RouteContext) (RouteDecision, error) {
	return RouteDecision{OutboundID: s.OutboundID}, nil
}
