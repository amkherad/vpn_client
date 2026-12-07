// Package packet defines a packet-oriented routing path independent of net.Conn.
package packet

import (
	"context"
	"net/netip"
)

type Plugin interface {
	ID() string
	Close() error
}

type Inbound interface {
	Plugin
	Start(context.Context, Handler) error
	WritePacket(context.Context, []byte) error
}
type Handler func(context.Context, []byte)
type Writer func(context.Context, []byte) error

// Outbound consumes a complete IP packet and may write zero or more response
// packets. ProcessPacket may be called concurrently by router workers. The
// outbound owns transport framing and any flow/session state it requires.
type Outbound interface {
	Plugin
	Start(context.Context) error
	ProcessPacket(context.Context, []byte, Writer) error
}

type Metadata struct {
	Version             int
	Protocol            uint8
	Source, Destination netip.Addr
}
type Selector interface {
	Select(context.Context, Metadata) (string, error)
}
type FixedSelector struct{ OutboundID string }

func (s FixedSelector) Select(context.Context, Metadata) (string, error) { return s.OutboundID, nil }
