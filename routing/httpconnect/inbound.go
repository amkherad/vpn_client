// Package httpconnect implements an HTTP CONNECT stream inbound.
package httpconnect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpn_client/routing"
)

const handshakeTimeout = 15 * time.Second

// Inbound accepts HTTP proxy requests and hands the established stream to the
// transport-neutral router. CONNECT requests become tunnels; ordinary HTTP
// requests are rewritten from proxy absolute-form to origin-form.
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
	requestBody *io.PipeReader
	destination routing.Destination
	metadata    routing.ConnectionMetadata
	connect     bool
	writeOnce   sync.Once
	closeOnce   sync.Once
}

func newConnection(conn net.Conn, accepted time.Time) (*connection, error) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, fmt.Errorf("read HTTP proxy request: %w", err)
	}
	isConnect := request.Method == http.MethodConnect
	host, port, err := requestDestination(request, isConnect)
	if err != nil {
		status := "400 Bad Request"
		if errors.Is(err, errUnsupportedProxyScheme) {
			status = "501 Not Implemented"
		}
		writeProxyError(conn, status)
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	result := &connection{
		Conn:        conn,
		reader:      reader,
		destination: routing.Destination{Network: "tcp", Host: host, Port: port},
		metadata:    routing.ConnectionMetadata{Source: conn.RemoteAddr(), Local: conn.LocalAddr(), AcceptedAt: accepted, Tags: map[string]string{"connection_type": "HTTP proxy"}},
		connect:     isConnect,
	}
	if isConnect {
		result.metadata.Tags["connection_type"] = "HTTP CONNECT"
		return result, nil
	}

	// The client sent proxy absolute-form. The origin server expects origin-form,
	// so serialize a normalized request into a pipe that the relay reads without
	// buffering a potentially large request body in memory.
	request.RequestURI = ""
	request.URL.Scheme = ""
	request.URL.Host = ""
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Proxy-Connection")
	request.Close = true
	request.Header.Set("Connection", "close")
	pipeReader, pipeWriter := io.Pipe()
	result.requestBody = pipeReader
	go func() {
		writeErr := request.Write(pipeWriter)
		_ = pipeWriter.CloseWithError(writeErr)
	}()
	return result, nil
}

var errUnsupportedProxyScheme = errors.New("plain HTTP proxy requests require the http scheme; use CONNECT for HTTPS")

func requestDestination(request *http.Request, connect bool) (string, uint16, error) {
	if connect {
		target := request.Host
		if target == "" && request.URL != nil {
			target = request.URL.Host
		}
		host, portText, err := net.SplitHostPort(target)
		if err != nil || strings.TrimSpace(host) == "" {
			return "", 0, errors.New("CONNECT target must contain a host and port")
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return "", 0, errors.New("CONNECT target has an invalid port")
		}
		return host, uint16(port), nil
	}
	if request.URL == nil {
		return "", 0, errors.New("HTTP proxy request has no URL")
	}
	if request.URL.Scheme != "" && !strings.EqualFold(request.URL.Scheme, "http") {
		return "", 0, errUnsupportedProxyScheme
	}
	target := request.URL.Host
	if target == "" {
		target = request.Host
	}
	host, portText, err := net.SplitHostPort(target)
	if err == nil {
		if strings.TrimSpace(host) == "" {
			return "", 0, errors.New("HTTP proxy target host is empty")
		}
		port, parseErr := strconv.ParseUint(portText, 10, 16)
		if parseErr != nil || port == 0 {
			return "", 0, errors.New("HTTP proxy target has an invalid port")
		}
		return host, uint16(port), nil
	}
	if strings.Contains(target, ":") && !strings.HasPrefix(target, "[") {
		return "", 0, errors.New("HTTP proxy target has an invalid host or port")
	}
	host = strings.Trim(target, "[]")
	if strings.TrimSpace(host) == "" {
		return "", 0, errors.New("HTTP proxy target host is empty")
	}
	return host, 80, nil
}

func writeProxyError(conn net.Conn, status string) {
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status)
}

func (c *connection) Read(p []byte) (int, error) {
	if c.requestBody != nil {
		return c.requestBody.Read(p)
	}
	return c.reader.Read(p)
}
func (c *connection) Destination() routing.Destination     { return c.destination }
func (c *connection) Metadata() routing.ConnectionMetadata { return c.metadata }

func (c *connection) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.requestBody != nil {
			_ = c.requestBody.Close()
		}
		err = c.Conn.Close()
	})
	return err
}

// CloseWrite preserves TCP half-close semantics through the HTTP CONNECT
// wrapper, allowing the remote side to finish sending its response after the
// client has finished sending its request.
func (c *connection) CloseWrite() error {
	closeWriter, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("underlying inbound connection does not support half-close")
	}
	return closeWriter.CloseWrite()
}

func (c *connection) Accept(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.connect {
		return nil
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
