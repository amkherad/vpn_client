// Package httpconnect implements an HTTP CONNECT stream inbound.
package httpconnect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpn_client/routing"
)

const handshakeTimeout = 15 * time.Second

// Inbound accepts HTTP CONNECT requests and hands the established tunnel stream
// to the transport-neutral router. Plain HTTP proxy requests are not supported.
type Inbound struct {
	id      string
	address string

	mu        sync.Mutex
	started   bool
	closed    bool
	listener  net.Listener
	done      chan struct{}
	closeOnce sync.Once
}

func New(id, address string) *Inbound { return &Inbound{id: id, address: address} }

func (i *Inbound) ID() string { return i.id }

func (i *Inbound) Start(ctx context.Context, handler routing.StreamHandler) error {
	if ctx == nil {
		return errors.New("HTTP CONNECT inbound requires a context")
	}
	if handler == nil {
		return errors.New("HTTP CONNECT inbound requires a stream handler")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return net.ErrClosed
	}
	if i.started {
		return nil
	}
	listener, err := net.Listen("tcp", i.address)
	if err != nil {
		return fmt.Errorf("listen for HTTP CONNECT proxy: %w", err)
	}
	i.listener = listener
	i.done = make(chan struct{})
	i.started = true
	context.AfterFunc(ctx, func() { _ = i.Close() })
	go i.accept(ctx, listener, handler)
	return nil
}

func (i *Inbound) accept(ctx context.Context, listener net.Listener, handler routing.StreamHandler) {
	defer close(i.done)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if temporary, ok := err.(interface{ Temporary() bool }); ok && temporary.Temporary() {
				continue
			}
			return
		}
		accepted := time.Now()
		go func() {
			stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
			connection, err := newConnection(conn, accepted)
			stopClose()
			if err != nil {
				_ = conn.Close()
				return
			}
			// The handler takes ownership; the router tracks the connection after
			// this callback returns, so its lifetime follows the router session.
			handler(ctx, connection)
		}()
	}
}

func (i *Inbound) Close() error {
	var closeErr error
	i.closeOnce.Do(func() {
		i.mu.Lock()
		i.closed = true
		listener, done := i.listener, i.done
		i.mu.Unlock()
		if listener != nil {
			closeErr = listener.Close()
		}
		if done != nil {
			<-done
		}
	})
	return closeErr
}

type connection struct {
	net.Conn
	reader      *bufio.Reader
	destination routing.Destination
	metadata    routing.ConnectionMetadata
	writeOnce   sync.Once
}

func newConnection(conn net.Conn, accepted time.Time) (*connection, error) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, fmt.Errorf("read HTTP proxy request: %w", err)
	}
	if request.Method != http.MethodConnect {
		_, _ = conn.Write([]byte("HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, errors.New("only HTTP CONNECT requests are supported")
	}
	target := request.Host
	if target == "" && request.URL != nil {
		target = request.URL.Host
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || strings.TrimSpace(host) == "" {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, errors.New("CONNECT target must contain a host and port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, errors.New("CONNECT target has an invalid port")
	}
	_ = conn.SetReadDeadline(time.Time{})
	return &connection{
		Conn:        conn,
		reader:      reader,
		destination: routing.Destination{Network: "tcp", Host: host, Port: uint16(port)},
		metadata:    routing.ConnectionMetadata{Source: conn.RemoteAddr(), Local: conn.LocalAddr(), AcceptedAt: accepted, Tags: map[string]string{"connection_type": "HTTP CONNECT"}},
	}, nil
}

func (c *connection) Read(p []byte) (int, error)           { return c.reader.Read(p) }
func (c *connection) Destination() routing.Destination     { return c.destination }
func (c *connection) Metadata() routing.ConnectionMetadata { return c.metadata }

func (c *connection) Accept(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	c.writeOnce.Do(func() {
		_, err = c.Conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	})
	return err
}

func (c *connection) Reject(ctx context.Context, reason routing.Rejection) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	status := "502 Bad Gateway"
	switch reason.Code {
	case routing.RejectInvalidDestination, routing.RejectInvalidMetadata:
		status = "400 Bad Request"
	case routing.RejectOverloaded, routing.RejectShuttingDown:
		status = "503 Service Unavailable"
	case "unsupported_method":
		status = "501 Not Implemented"
	}
	_, err := fmt.Fprintf(c.Conn, "HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status)
	return err
}
