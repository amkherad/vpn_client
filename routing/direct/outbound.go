// Package direct provides the DefaultRoute stream outbound. It uses Go's
// standard TCP dialer and therefore follows the host operating system's routes.
package direct

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"vpn_client/routing"
)

const OutboundID = "default-route"

type Outbound struct{ dialer net.Dialer }

func New() *Outbound                              { return &Outbound{} }
func (*Outbound) ID() string                      { return OutboundID }
func (*Outbound) Start(ctx context.Context) error { return ctx.Err() }
func (*Outbound) Close() error                    { return nil }

func (o *Outbound) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if request.Destination.Network != "tcp" {
		return nil, fmt.Errorf("direct outbound does not support network %q", request.Destination.Network)
	}
	address := net.JoinHostPort(request.Destination.Host, strconv.Itoa(int(request.Destination.Port)))
	conn, err := o.dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial destination through DefaultRoute: %w", err)
	}
	return conn, nil
}
