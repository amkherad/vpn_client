package routing

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeInbound struct {
	id      string
	mu      sync.Mutex
	handler StreamHandler
	started bool
	closed  atomic.Int32
	order   *[]string
}

func (f *fakeInbound) ID() string { return f.id }
func (f *fakeInbound) Start(_ context.Context, handler StreamHandler) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
	f.handler = handler
	if f.order != nil {
		*f.order = append(*f.order, "inbound:start")
	}
	return nil
}
func (f *fakeInbound) Close() error {
	f.closed.Add(1)
	f.mu.Lock()
	f.started = false
	f.mu.Unlock()
	if f.order != nil {
		*f.order = append(*f.order, "inbound:close")
	}
	return nil
}
func (f *fakeInbound) emit(conn InboundConnection) bool {
	f.mu.Lock()
	handler, started := f.handler, f.started
	f.mu.Unlock()
	if !started || handler == nil {
		return false
	}
	handler(context.Background(), conn)
	return true
}

type fakeOutbound struct {
	id       string
	mu       sync.Mutex
	started  bool
	startErr error
	dialErr  error
	dial     func(DialRequest) (net.Conn, error)
	requests []DialRequest
	startedN atomic.Int32
	closedN  atomic.Int32
	order    *[]string
}

func (f *fakeOutbound) ID() string { return f.id }
func (f *fakeOutbound) Start(context.Context) error {
	f.startedN.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.order != nil {
		*f.order = append(*f.order, f.id+":start")
	}
	if f.startErr == nil {
		f.started = true
	}
	return f.startErr
}
func (f *fakeOutbound) Dial(_ context.Context, request DialRequest) (net.Conn, error) {
	f.mu.Lock()
	f.requests = append(f.requests, request)
	dial, err := f.dial, f.dialErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if dial != nil {
		return dial(request)
	}
	return nil, errors.New("no fake dial implementation")
}
func (f *fakeOutbound) Close() error {
	f.closedN.Add(1)
	f.mu.Lock()
	f.started = false
	f.mu.Unlock()
	if f.order != nil {
		*f.order = append(*f.order, f.id+":close")
	}
	return nil
}
func (f *fakeOutbound) getRequests() []DialRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]DialRequest(nil), f.requests...)
}

type fakeSelector struct {
	decision RouteDecision
	err      error
	seen     chan RouteContext
}

func (f fakeSelector) Select(_ context.Context, route RouteContext) (RouteDecision, error) {
	if f.seen != nil {
		f.seen <- route
	}
	return f.decision, f.err
}

type fakeInboundConn struct {
	net.Conn
	destination Destination
	metadata    ConnectionMetadata
	acceptErr   error
	rejectErr   error
	accepted    atomic.Int32
	rejected    atomic.Int32
	closed      atomic.Int32
	mu          sync.Mutex
	reason      Rejection
}

func (f *fakeInboundConn) Destination() Destination { return f.destination }
func (f *fakeInboundConn) Metadata() ConnectionMetadata {
	return f.metadata
}
func (f *fakeInboundConn) Accept(context.Context) error {
	f.accepted.Add(1)
	return f.acceptErr
}
func (f *fakeInboundConn) Reject(_ context.Context, reason Rejection) error {
	f.rejected.Add(1)
	f.mu.Lock()
	f.reason = reason
	f.mu.Unlock()
	return f.rejectErr
}
func (f *fakeInboundConn) Close() error {
	f.closed.Add(1)
	return f.Conn.Close()
}
func (f *fakeInboundConn) getRejection() Rejection {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason
}

func newFakeConn() (*fakeInboundConn, net.Conn) {
	core, peer := net.Pipe()
	return &fakeInboundConn{
		Conn:        core,
		destination: Destination{Network: "tcp", Host: "example.test", Port: 443},
		metadata:    ConnectionMetadata{AcceptedAt: time.Now(), Tags: map[string]string{"test": "yes"}},
	}, peer
}

func newRouterForTest(t *testing.T, inbound *fakeInbound, outbound *fakeOutbound, selector RouteSelector, max int, timeout time.Duration) *Router {
	t.Helper()
	if selector == nil {
		selector = FixedRouteSelector{OutboundID: outbound.id}
	}
	router, err := NewRouter(RouterConfig{
		Inbound: inbound, Outbounds: []StreamOutbound{outbound}, Selector: selector,
		MaxConnections: max, ShutdownTimeout: timeout,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return router
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition did not become true before timeout")
}

func closeRouter(t *testing.T, router *Router) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := router.Shutdown(ctx); err != nil {
		t.Fatalf("router shutdown: %v", err)
	}
}

func TestRouterStartupAndShutdownOrder(t *testing.T) {
	var order []string
	inbound := &fakeInbound{id: "in", order: &order}
	outbound := &fakeOutbound{id: "out", order: &order}
	left, right := net.Pipe()
	outbound.dial = func(DialRequest) (net.Conn, error) { return right, nil }
	router, err := NewRouter(RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); err != nil {
		t.Fatalf("idempotent start: %v", err)
	}
	closeRouter(t, router)
	_ = left.Close()
	if !reflect.DeepEqual(order, []string{"out:start", "inbound:start", "inbound:close", "out:close"}) {
		t.Fatalf("unexpected lifecycle order: %#v", order)
	}
	if inbound.closed.Load() != 1 || outbound.closedN.Load() != 1 || outbound.startedN.Load() != 1 {
		t.Fatalf("idempotence failed: inbound close=%d outbound start=%d close=%d", inbound.closed.Load(), outbound.startedN.Load(), outbound.closedN.Load())
	}
	if err := router.Start(context.Background()); !errors.Is(err, ErrAlreadyShutdown) {
		t.Fatalf("start after shutdown = %v, want ErrAlreadyShutdown", err)
	}
}

func TestRouterStartupFailureCleansUpStartedOutbound(t *testing.T) {
	order := []string{}
	inbound := &fakeInbound{id: "in", order: &order}
	outbound := &fakeOutbound{id: "out", order: &order}
	inboundStartErr := errors.New("listen failed")
	// A failing inbound implementation records startup and then reports failure.
	badInbound := &startFailInbound{fakeInbound: inbound, err: inboundStartErr}
	router, err := NewRouter(RouterConfig{Inbound: badInbound, Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); !errors.Is(err, inboundStartErr) {
		t.Fatalf("Start error = %v, want wrapped inbound error", err)
	}
	if !reflect.DeepEqual(order, []string{"out:start", "inbound:start", "inbound:close", "out:close"}) {
		t.Fatalf("unexpected cleanup order: %#v", order)
	}
}

type startFailInbound struct {
	*fakeInbound
	err error
}

func (f *startFailInbound) Start(ctx context.Context, handler StreamHandler) error {
	_ = f.fakeInbound.Start(ctx, handler)
	return f.err
}

func TestFixedRouteSelector(t *testing.T) {
	got, err := (FixedRouteSelector{OutboundID: "chosen"}).Select(context.Background(), RouteContext{})
	if err != nil || got.OutboundID != "chosen" {
		t.Fatalf("Select() = %#v, %v", got, err)
	}
}

func TestRouterForwardsDestinationAndBidirectionalTraffic(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	serverSide := make(chan net.Conn, 1)
	outbound.dial = func(DialRequest) (net.Conn, error) {
		client, server := net.Pipe()
		serverSide <- server
		return client, nil
	}
	selectorSeen := make(chan RouteContext, 1)
	router := newRouterForTest(t, inbound, outbound, fakeSelector{decision: RouteDecision{OutboundID: "out"}, seen: selectorSeen}, 8, time.Second)
	defer closeRouter(t, router)
	connection, client := newFakeConn()
	if !inbound.emit(connection) {
		t.Fatal("inbound was not running")
	}
	server := <-serverSide
	defer server.Close()
	waitFor(t, func() bool { return connection.accepted.Load() == 1 })
	select {
	case route := <-selectorSeen:
		if route.InboundID != "in" || route.Destination.Host != "example.test" || route.Metadata.Tags["test"] != "yes" {
			t.Fatalf("unexpected route context: %#v", route)
		}
	case <-time.After(time.Second):
		t.Fatal("route selector was not called")
	}
	want := Destination{Network: "tcp", Host: "example.test", Port: 443}
	requests := outbound.getRequests()
	if len(requests) != 1 || requests[0].Destination != want {
		t.Fatalf("outbound requests = %#v, want destination %#v", requests, want)
	}
	writeRead(t, client, server, "client-to-server")
	writeRead(t, server, client, "server-to-client")
	_ = client.Close()
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
	if connection.closed.Load() != 1 {
		t.Fatalf("inbound connection closed %d times", connection.closed.Load())
	}
}

func writeRead(t *testing.T, writer net.Conn, reader net.Conn, value string) {
	t.Helper()
	read := make(chan string, 1)
	go func() {
		buffer := make([]byte, len(value))
		_, _ = io.ReadFull(reader, buffer)
		read <- string(buffer)
	}()
	if _, err := io.WriteString(writer, value); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-read:
		if got != value {
			t.Fatalf("got %q, want %q", got, value)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for relayed data")
	}
}

func TestRelayPreservesHalfClose(t *testing.T) {
	left, leftPeer := tcpPair(t)
	right, rightPeer := tcpPair(t)
	relayDone := make(chan error, 1)
	go func() { relayDone <- Relay(context.Background(), left, right, 128) }()

	if _, err := io.WriteString(leftPeer, "request"); err != nil {
		t.Fatal(err)
	}
	if err := leftPeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(rightPeer)
	if err != nil {
		t.Fatal(err)
	}
	if string(request) != "request" {
		t.Fatalf("right side received %q", request)
	}
	if _, err := io.WriteString(rightPeer, "response"); err != nil {
		t.Fatal(err)
	}
	if err := rightPeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(leftPeer)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "response" {
		t.Fatalf("left side received %q", response)
	}
	select {
	case err := <-relayDone:
		if err != nil {
			t.Fatalf("Relay returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not finish after both half-closes")
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server := <-accepted:
		return client, server
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("TCP pair accept timeout")
	}
	return nil, nil
}

func TestRouterHandlesMultipleConcurrentConnections(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	servers := make(chan net.Conn, 4)
	outbound.dial = func(DialRequest) (net.Conn, error) {
		client, server := net.Pipe()
		servers <- server
		return client, nil
	}
	router := newRouterForTest(t, inbound, outbound, nil, 4, time.Second)
	defer closeRouter(t, router)
	clients := make([]net.Conn, 0, 3)
	serverConns := make([]net.Conn, 0, 3)
	for index := 0; index < 3; index++ {
		connection, client := newFakeConn()
		clients = append(clients, client)
		if !inbound.emit(connection) {
			t.Fatal("inbound was not running")
		}
		serverConns = append(serverConns, <-servers)
	}
	waitFor(t, func() bool { return router.ActiveConnections() == 3 })
	for index := range clients {
		writeRead(t, clients[index], serverConns[index], "parallel")
	}
	for _, client := range clients {
		_ = client.Close()
	}
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
}

func TestRoutingAndDialFailuresRejectInbound(t *testing.T) {
	tests := []struct {
		name       string
		selector   RouteSelector
		dialErr    error
		wantReason string
	}{
		{name: "missing route", selector: fakeSelector{err: errors.New("no route")}, wantReason: RejectRouteFailed},
		{name: "unknown outbound", selector: fakeSelector{decision: RouteDecision{OutboundID: "missing"}}, wantReason: RejectUnknownOutbound},
		{name: "dial failure", selector: FixedRouteSelector{OutboundID: "out"}, dialErr: errors.New("dial failed"), wantReason: RejectDialFailed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inbound := &fakeInbound{id: "in"}
			outbound := &fakeOutbound{id: "out", dialErr: test.dialErr}
			router := newRouterForTest(t, inbound, outbound, test.selector, 4, time.Second)
			defer closeRouter(t, router)
			connection, peer := newFakeConn()
			defer peer.Close()
			inbound.emit(connection)
			waitFor(t, func() bool { return connection.rejected.Load() == 1 })
			if got := connection.getRejection().Code; got != test.wantReason {
				t.Fatalf("rejection code = %q, want %q", got, test.wantReason)
			}
			waitFor(t, func() bool { return router.ActiveConnections() == 0 })
			if connection.closed.Load() != 1 {
				t.Fatalf("inbound closed %d times", connection.closed.Load())
			}
		})
	}
}

func TestInvalidDestinationAndMetadataRejected(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*fakeInboundConn)
		wantReason string
	}{
		{name: "network", mutate: func(c *fakeInboundConn) { c.destination.Network = "udp" }, wantReason: RejectInvalidDestination},
		{name: "host", mutate: func(c *fakeInboundConn) { c.destination.Host = "bad host" }, wantReason: RejectInvalidDestination},
		{name: "port", mutate: func(c *fakeInboundConn) { c.destination.Port = 0 }, wantReason: RejectInvalidDestination},
		{name: "timestamp", mutate: func(c *fakeInboundConn) { c.metadata.AcceptedAt = time.Time{} }, wantReason: RejectInvalidMetadata},
		{name: "tag", mutate: func(c *fakeInboundConn) { c.metadata.Tags = map[string]string{"": "x"} }, wantReason: RejectInvalidMetadata},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inbound := &fakeInbound{id: "in"}
			outbound := &fakeOutbound{id: "out"}
			outbound.dial = func(DialRequest) (net.Conn, error) { return nil, errors.New("should not dial") }
			router := newRouterForTest(t, inbound, outbound, nil, 2, time.Second)
			defer closeRouter(t, router)
			connection, peer := newFakeConn()
			defer peer.Close()
			test.mutate(connection)
			inbound.emit(connection)
			waitFor(t, func() bool { return connection.rejected.Load() == 1 })
			if got := connection.getRejection().Code; got != test.wantReason {
				t.Fatalf("rejection code %q, want %q", got, test.wantReason)
			}
			if len(outbound.getRequests()) != 0 {
				t.Fatal("invalid connection was dialed")
			}
		})
	}
}

func TestMaximumConnectionLimitRejectsOverflow(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	firstServer := make(chan net.Conn, 1)
	outbound.dial = func(DialRequest) (net.Conn, error) {
		client, server := net.Pipe()
		firstServer <- server
		return client, nil
	}
	router := newRouterForTest(t, inbound, outbound, nil, 1, time.Second)
	defer closeRouter(t, router)
	first, firstPeer := newFakeConn()
	defer firstPeer.Close()
	inbound.emit(first)
	server := <-firstServer
	defer server.Close()
	waitFor(t, func() bool { return first.accepted.Load() == 1 })
	second, secondPeer := newFakeConn()
	defer secondPeer.Close()
	inbound.emit(second)
	waitFor(t, func() bool { return second.rejected.Load() == 1 })
	if got := second.getRejection().Code; got != RejectOverloaded {
		t.Fatalf("rejection code %q, want %q", got, RejectOverloaded)
	}
	_ = firstPeer.Close()
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
}

func TestContextCancellationShutsDownRouterAndSessions(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	var remote net.Conn
	outbound.dial = func(DialRequest) (net.Conn, error) {
		client, server := net.Pipe()
		remote = server
		return client, nil
	}
	router, err := NewRouter(RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}, ShutdownTimeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	if err := router.Start(parent); err != nil {
		t.Fatal(err)
	}
	connection, peer := newFakeConn()
	defer peer.Close()
	inbound.emit(connection)
	waitFor(t, func() bool { return connection.accepted.Load() == 1 })
	cancel()
	waitFor(t, func() bool { return router.ActiveConnections() == 0 && outbound.closedN.Load() == 1 })
	if connection.closed.Load() != 1 {
		t.Fatalf("inbound closed %d times", connection.closed.Load())
	}
	if remote == nil {
		t.Fatal("outbound connection was not established")
	}
}

func TestShutdownWaitsGracefullyAndForcesAfterDeadline(t *testing.T) {
	t.Run("graceful", func(t *testing.T) {
		inbound := &fakeInbound{id: "in"}
		outbound := &fakeOutbound{id: "out"}
		var peer net.Conn
		outbound.dial = func(DialRequest) (net.Conn, error) {
			client, server := net.Pipe()
			peer = server
			return client, nil
		}
		router := newRouterForTest(t, inbound, outbound, nil, 2, time.Second)
		connection, client := newFakeConn()
		inbound.emit(connection)
		waitFor(t, func() bool { return connection.accepted.Load() == 1 })
		go func() { time.Sleep(25 * time.Millisecond); _ = client.Close(); _ = peer.Close() }()
		closeRouter(t, router)
		if connection.closed.Load() != 1 || outbound.closedN.Load() != 1 {
			t.Fatalf("cleanup counts inbound=%d outbound=%d", connection.closed.Load(), outbound.closedN.Load())
		}
	})

	t.Run("forced", func(t *testing.T) {
		inbound := &fakeInbound{id: "in"}
		outbound := &fakeOutbound{id: "out"}
		outbound.dial = func(DialRequest) (net.Conn, error) { left, _ := net.Pipe(); return left, nil }
		router := newRouterForTest(t, inbound, outbound, nil, 2, 40*time.Millisecond)
		connection, peer := newFakeConn()
		defer peer.Close()
		inbound.emit(connection)
		waitFor(t, func() bool { return connection.accepted.Load() == 1 })
		started := time.Now()
		err := router.Shutdown(context.Background())
		if err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("forced shutdown error = %v, want deadline error", err)
		}
		if time.Since(started) > time.Second {
			t.Fatal("forced shutdown took too long")
		}
		if router.ActiveConnections() != 0 || connection.closed.Load() != 1 || outbound.closedN.Load() != 1 {
			t.Fatalf("forced cleanup failed: active=%d inbound closes=%d outbound closes=%d", router.ActiveConnections(), connection.closed.Load(), outbound.closedN.Load())
		}
	})
}

func TestConstructorRejectsMissingAndDuplicateDependencies(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	tests := []struct {
		name   string
		config RouterConfig
	}{
		{name: "missing inbound", config: RouterConfig{Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}}},
		{name: "missing outbound", config: RouterConfig{Inbound: inbound, Selector: FixedRouteSelector{OutboundID: "out"}}},
		{name: "missing selector", config: RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound}}},
		{name: "duplicate IDs", config: RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound, &fakeOutbound{id: "out"}}, Selector: FixedRouteSelector{OutboundID: "out"}}},
		{name: "cross plugin duplicate", config: RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{&fakeOutbound{id: "in"}}, Selector: FixedRouteSelector{OutboundID: "in"}}},
		{name: "invalid maximum", config: RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}, MaxConnections: -1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewRouter(test.config, nil); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewRouter error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestRelayCancellationClosesBothConnections(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Relay(ctx, left, right, 64) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Relay error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Relay did not stop after cancellation")
	}
}

func TestSelectedRouteOutboundIsUsed(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	selected := &fakeOutbound{id: "selected"}
	other := &fakeOutbound{id: "other"}
	remote := make(chan net.Conn, 1)
	selected.dial = func(DialRequest) (net.Conn, error) { a, b := net.Pipe(); remote <- b; return a, nil }
	other.dial = func(DialRequest) (net.Conn, error) { return nil, errors.New("wrong outbound") }
	router, err := NewRouter(RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{selected, other}, Selector: FixedRouteSelector{OutboundID: "selected"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	connection, peer := newFakeConn()
	defer peer.Close()
	inbound.emit(connection)
	server := <-remote
	defer server.Close()
	waitFor(t, func() bool { return connection.accepted.Load() == 1 })
	if len(selected.getRequests()) != 1 || len(other.getRequests()) != 0 {
		t.Fatal("router did not use selected outbound")
	}
	_ = peer.Close()
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
	closeRouter(t, router)
}

func TestAcceptFailureClosesBothConnections(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	remote := make(chan net.Conn, 1)
	outbound.dial = func(DialRequest) (net.Conn, error) {
		client, server := net.Pipe()
		remote <- server
		return client, nil
	}
	router := newRouterForTest(t, inbound, outbound, nil, 2, time.Second)
	connection, peer := newFakeConn()
	defer peer.Close()
	connection.acceptErr = errors.New("accept handshake failed")
	inbound.emit(connection)
	server := <-remote
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
	if connection.closed.Load() != 1 {
		t.Fatalf("inbound close count = %d", connection.closed.Load())
	}
	// The outbound's peer observes closure when the router disposes its side.
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Fatal("outbound connection remained open after failed inbound acceptance")
	}
	_ = server.Close()
}

func TestConnectionMetadataTagsAreCopiedForOutbound(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	remote := make(chan net.Conn, 1)
	outbound.dial = func(DialRequest) (net.Conn, error) { a, b := net.Pipe(); remote <- b; return a, nil }
	router := newRouterForTest(t, inbound, outbound, nil, 1, time.Second)
	connection, peer := newFakeConn()
	defer peer.Close()
	inbound.emit(connection)
	server := <-remote
	defer server.Close()
	waitFor(t, func() bool { return len(outbound.getRequests()) == 1 })
	connection.metadata.Tags["test"] = "mutated"
	if outbound.getRequests()[0].Metadata.Tags["test"] != "yes" {
		t.Fatal("outbound metadata shares mutable inbound tags")
	}
	_ = peer.Close()
	waitFor(t, func() bool { return router.ActiveConnections() == 0 })
	closeRouter(t, router)
}

func TestShutdownContextDeadlineForcesSession(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out"}
	outbound.dial = func(DialRequest) (net.Conn, error) { a, _ := net.Pipe(); return a, nil }
	router := newRouterForTest(t, inbound, outbound, nil, 1, time.Second)
	connection, peer := newFakeConn()
	defer peer.Close()
	inbound.emit(connection)
	waitFor(t, func() bool { return connection.accepted.Load() == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := router.Shutdown(ctx); err == nil {
		t.Fatal("expected caller deadline error")
	}
	if router.ActiveConnections() != 0 {
		t.Fatalf("active connections after shutdown: %d", router.ActiveConnections())
	}
}

func TestStartFailureOfOutboundClosesItAndStops(t *testing.T) {
	inbound := &fakeInbound{id: "in"}
	outbound := &fakeOutbound{id: "out", startErr: errors.New("init failed")}
	router, err := NewRouter(RouterConfig{Inbound: inbound, Outbounds: []StreamOutbound{outbound}, Selector: FixedRouteSelector{OutboundID: "out"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "init failed") {
		t.Fatalf("unexpected startup result: %v", err)
	}
	if inbound.started || inbound.closed.Load() != 0 || outbound.closedN.Load() != 1 {
		t.Fatalf("unexpected resources after failed outbound start: inbound started=%v closed=%d outbound closed=%d", inbound.started, inbound.closed.Load(), outbound.closedN.Load())
	}
}
