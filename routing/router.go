package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrInvalidConfig            = errors.New("invalid router configuration")
	ErrAlreadyShutdown          = errors.New("router has been shut down")
	ErrGracefulShutdownDeadline = errors.New("router graceful shutdown deadline reached")
)

const (
	RejectInvalidDestination = "invalid_destination"
	RejectInvalidMetadata    = "invalid_metadata"
	RejectRouteFailed        = "route_failed"
	RejectUnknownOutbound    = "unknown_outbound"
	RejectDialFailed         = "outbound_dial_failed"
	RejectOverloaded         = "overloaded"
	RejectShuttingDown       = "shutting_down"
)

type RouterConfig struct {
	Inbound         StreamInbound
	Outbounds       []StreamOutbound
	Selector        RouteSelector
	MaxConnections  int // Optional admission limit; zero allows connections until system resources are exhausted.
	CopyBufferSize  int
	ShutdownTimeout time.Duration
	OnConnection    ConnectionObserver
}

type routerState uint8

const (
	stateNew routerState = iota
	stateStarting
	stateRunning
	stateStopping
	stateStopped
)

type Router struct {
	cfg      RouterConfig
	logger   *slog.Logger
	outbound map[string]StreamOutbound
	outOrder []string

	opMu  sync.Mutex // Serializes Start and Shutdown.
	mu    sync.Mutex
	state routerState

	accepting bool
	ctx       context.Context
	cancel    context.CancelFunc

	active       map[uint64]*session
	nextSession  uint64
	capacity     chan struct{}
	sessionsIdle chan struct{}

	closeInbound sync.Once
	closeOut     map[string]*sync.Once
	shutdownErr  error
}

type session struct {
	id         uint64
	ctx        context.Context
	cancel     context.CancelFunc
	stopFrom   context.CancelFunc
	conns      *connectionPair
	snapshotMu sync.Mutex
	snapshot   ConnectionSnapshot
}

func NewRouter(config RouterConfig, logger *slog.Logger) (*Router, error) {
	if config.Inbound == nil {
		return nil, fmt.Errorf("%w: stream inbound is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(config.Inbound.ID()) == "" {
		return nil, fmt.Errorf("%w: inbound ID must not be empty", ErrInvalidConfig)
	}
	if len(config.Outbounds) == 0 {
		return nil, fmt.Errorf("%w: at least one stream outbound is required", ErrInvalidConfig)
	}
	if config.Selector == nil {
		return nil, fmt.Errorf("%w: route selector is required", ErrInvalidConfig)
	}
	if config.MaxConnections < 0 {
		return nil, fmt.Errorf("%w: max connections must not be negative", ErrInvalidConfig)
	}
	if config.CopyBufferSize == 0 {
		config.CopyBufferSize = DefaultCopyBufferSize
	}
	if config.CopyBufferSize < 1 {
		return nil, fmt.Errorf("%w: copy buffer size must be positive", ErrInvalidConfig)
	}
	if config.ShutdownTimeout == 0 {
		config.ShutdownTimeout = 10 * time.Second
	}
	if config.ShutdownTimeout < 0 {
		return nil, fmt.Errorf("%w: shutdown timeout must not be negative", ErrInvalidConfig)
	}

	allIDs := map[string]string{config.Inbound.ID(): "inbound"}
	outbounds := make(map[string]StreamOutbound, len(config.Outbounds))
	outOrder := make([]string, 0, len(config.Outbounds))
	closeOut := make(map[string]*sync.Once, len(config.Outbounds))
	for _, outbound := range config.Outbounds {
		if outbound == nil {
			return nil, fmt.Errorf("%w: stream outbound must not be nil", ErrInvalidConfig)
		}
		id := strings.TrimSpace(outbound.ID())
		if id == "" {
			return nil, fmt.Errorf("%w: outbound ID must not be empty", ErrInvalidConfig)
		}
		if previous, exists := allIDs[id]; exists {
			return nil, fmt.Errorf("%w: duplicate plugin ID %q (%s and outbound)", ErrInvalidConfig, id, previous)
		}
		allIDs[id] = "outbound"
		outbounds[id] = outbound
		outOrder = append(outOrder, id)
		closeOut[id] = &sync.Once{}
	}
	if fixed, ok := config.Selector.(FixedRouteSelector); ok {
		if _, exists := outbounds[fixed.OutboundID]; !exists {
			return nil, fmt.Errorf("%w: fixed selector references unknown outbound %q", ErrInvalidConfig, fixed.OutboundID)
		}
	}
	if fixed, ok := config.Selector.(*FixedRouteSelector); ok {
		if fixed == nil {
			return nil, fmt.Errorf("%w: route selector must not be nil", ErrInvalidConfig)
		}
		if _, exists := outbounds[fixed.OutboundID]; !exists {
			return nil, fmt.Errorf("%w: fixed selector references unknown outbound %q", ErrInvalidConfig, fixed.OutboundID)
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	idle := make(chan struct{})
	close(idle)
	return &Router{
		cfg:          config,
		logger:       logger.With("component", "router"),
		outbound:     outbounds,
		outOrder:     outOrder,
		active:       make(map[uint64]*session),
		capacity:     makeCapacity(config.MaxConnections),
		sessionsIdle: idle,
		closeOut:     closeOut,
	}, nil
}

func makeCapacity(maxConnections int) chan struct{} {
	if maxConnections == 0 {
		return nil
	}
	return make(chan struct{}, maxConnections)
}

// Start initializes outbounds before the inbound. It returns once the inbound
// reports that it is ready to accept connections.
func (r *Router) Start(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: start context must not be nil", ErrInvalidConfig)
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.mu.Lock()
	switch r.state {
	case stateRunning:
		r.mu.Unlock()
		return nil
	case stateStopping, stateStopped:
		r.mu.Unlock()
		return ErrAlreadyShutdown
	case stateStarting:
		// opMu makes this state unreachable for a second caller.
	}
	r.state = stateStarting
	r.ctx, r.cancel = context.WithCancel(context.Background())
	lifetimeCtx := r.ctx
	stopStartupCancellation := context.AfterFunc(ctx, r.cancel)
	r.mu.Unlock()
	defer stopStartupCancellation()

	started := make([]string, 0, len(r.outbound))
	for _, id := range r.outOrder {
		outbound := r.outbound[id]
		if err := outbound.Start(lifetimeCtx); err != nil {
			r.logger.Error("outbound startup failed", "outbound_id", id, "error", err)
			_ = r.closeOutbound(id)
			r.failStart(started)
			return fmt.Errorf("start outbound %q: %w", id, err)
		}
		started = append(started, id)
		r.logger.Info("outbound started", "outbound_id", id)
	}
	if err := ctx.Err(); err != nil {
		r.failStart(started)
		return fmt.Errorf("router startup canceled: %w", err)
	}
	if err := lifetimeCtx.Err(); err != nil {
		r.failStart(started)
		return fmt.Errorf("router startup canceled: %w", err)
	}

	r.mu.Lock()
	r.accepting = true
	r.mu.Unlock()
	if err := r.cfg.Inbound.Start(lifetimeCtx, r.handleInbound); err != nil {
		r.mu.Lock()
		r.accepting = false
		r.mu.Unlock()
		r.logger.Error("inbound startup failed: "+err.Error(), "inbound_id", r.cfg.Inbound.ID(), "error", err)
		_ = r.closeInboundPlugin()
		r.failStart(started)
		return fmt.Errorf("start inbound %q: %w", r.cfg.Inbound.ID(), err)
	}
	if err := lifetimeCtx.Err(); err != nil {
		r.mu.Lock()
		r.accepting = false
		r.mu.Unlock()
		_ = r.closeInboundPlugin()
		r.failStart(started)
		return fmt.Errorf("router startup canceled: %w", err)
	}

	r.mu.Lock()
	r.state = stateRunning
	r.mu.Unlock()
	r.logger.Info("router started", "inbound_id", r.cfg.Inbound.ID(), "outbound_count", len(r.outbound))
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), r.cfg.ShutdownTimeout)
			defer cancel()
			_ = r.Shutdown(shutdownCtx)
		case <-lifetimeCtx.Done():
		}
	}()
	return nil
}

func (r *Router) failStart(started []string) {
	r.mu.Lock()
	r.accepting = false
	active := make([]*session, 0, len(r.active))
	for _, current := range r.active {
		active = append(active, current)
	}
	idle := r.sessionsIdle
	r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
	}
	for _, current := range active {
		current.cancel()
		current.conns.Close()
	}
	if len(active) != 0 {
		<-idle
	}
	for i := len(started) - 1; i >= 0; i-- {
		_ = r.closeOutbound(started[i])
	}
	r.mu.Lock()
	r.state = stateStopped
	r.mu.Unlock()
}

// Shutdown stops the inbound first, lets active sessions drain, then forces
// remaining sessions closed after the configured or caller deadline.
func (r *Router) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("shutdown context must not be nil")
	}
	// A shutdown racing a blocking startup cancels component initialization
	// before waiting for the lifecycle operation lock.
	r.mu.Lock()
	if r.state == stateStarting && r.cancel != nil {
		r.cancel()
	}
	r.mu.Unlock()
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.mu.Lock()
	if r.state == stateStopped {
		err := r.shutdownErr
		r.mu.Unlock()
		return err
	}
	r.state = stateStopping
	r.accepting = false
	idle := r.sessionsIdle
	r.mu.Unlock()

	r.logger.Info("router shutdown started")
	var shutdownErrors []error
	if err := r.closeInboundPlugin(); err != nil {
		shutdownErrors = append(shutdownErrors, fmt.Errorf("close inbound: %w", err))
	}

	deadlineCtx, cancelDeadline := context.WithTimeout(ctx, r.cfg.ShutdownTimeout)
	select {
	case <-idle:
	case <-deadlineCtx.Done():
		r.logger.Warn("router shutdown deadline reached; forcing active sessions closed", "active_connections", r.ActiveConnections())
		r.forceSessions()
		// Closing both session sockets and canceling the route/dial context unblocks
		// normal net.Conn operations. A plugin must honor Close and context contracts.
		<-idle
		if !errors.Is(deadlineCtx.Err(), context.Canceled) || ctx.Err() != nil {
			shutdownErrors = append(shutdownErrors, fmt.Errorf("%w: %w", ErrGracefulShutdownDeadline, deadlineCtx.Err()))
		}
	}
	cancelDeadline()

	if r.cancel != nil {
		r.cancel()
	}
	for _, id := range r.outOrder {
		if err := r.closeOutbound(id); err != nil {
			shutdownErrors = append(shutdownErrors, fmt.Errorf("close outbound %q: %w", id, err))
		}
	}
	r.mu.Lock()
	r.state = stateStopped
	r.shutdownErr = errors.Join(shutdownErrors...)
	result := r.shutdownErr
	r.mu.Unlock()
	r.logger.Info("router shutdown complete", "error", result)
	return result
}

func (r *Router) forceSessions() {
	r.mu.Lock()
	active := make([]*session, 0, len(r.active))
	for _, current := range r.active {
		active = append(active, current)
	}
	r.mu.Unlock()
	for _, current := range active {
		current.cancel()
		current.conns.Close()
	}
}

func (r *Router) closeInboundPlugin() error {
	var err error
	r.closeInbound.Do(func() { err = r.cfg.Inbound.Close() })
	return err
}

func (r *Router) closeOutbound(id string) error {
	var err error
	if once := r.closeOut[id]; once != nil {
		once.Do(func() { err = r.outbound[id].Close() })
	}
	return err
}

func (r *Router) ActiveConnections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.active)
}

func (r *Router) handleInbound(ctx context.Context, inbound InboundConnection) {
	if inbound == nil {
		r.logger.Error("inbound delivered a nil connection", "inbound_id", r.cfg.Inbound.ID())
		return
	}
	current, rejection, err := r.registerSession(ctx, inbound)
	if err != nil {
		r.logger.Warn("inbound connection rejected", "reason", rejection.Code, "error", err, "active_connections", r.ActiveConnections(), "max_connections", cap(r.capacity))
		r.rejectAndClose(inbound, rejection)
		return
	}
	r.logger.Info("inbound connection received", "inbound_id", r.cfg.Inbound.ID(), "active_connections", r.ActiveConnections())
	go r.runSession(current, inbound)
}

func (r *Router) registerSession(parent context.Context, inbound InboundConnection) (*session, Rejection, error) {
	if parent == nil {
		parent = context.Background()
	}
	r.mu.Lock()
	if !r.accepting || r.ctx == nil {
		r.mu.Unlock()
		return nil, Rejection{Code: RejectShuttingDown, Message: "router is shutting down"}, errors.New("router is not accepting connections")
	}
	if r.capacity != nil {
		select {
		case r.capacity <- struct{}{}:
		default:
			r.mu.Unlock()
			return nil, Rejection{Code: RejectOverloaded, Message: "router connection limit reached"}, errors.New("maximum concurrent connections reached")
		}
	}
	if len(r.active) == 0 {
		r.sessionsIdle = make(chan struct{})
	}
	r.nextSession++
	sessionCtx, cancel := context.WithCancel(r.ctx)
	stopParent := context.AfterFunc(parent, cancel)
	startedAt := time.Now()
	destination := inbound.Destination()
	current := &session{id: r.nextSession, ctx: sessionCtx, cancel: cancel, stopFrom: func() { stopParent(); cancel() }, conns: newConnectionPair(inbound), snapshot: ConnectionSnapshot{ID: fmt.Sprintf("%s:%d", r.cfg.Inbound.ID(), r.nextSession), Type: "stream", Identifier: trafficIdentifier(destination.Host), InboundID: r.cfg.Inbound.ID(), Destination: destination, State: "routing", StartedAt: startedAt, UpdatedAt: startedAt}}
	r.active[current.id] = current
	r.mu.Unlock()
	r.observe(current)
	return current, Rejection{}, nil
}

func (r *Router) observe(current *session) {
	if r.cfg.OnConnection != nil {
		current.snapshotMu.Lock()
		r.cfg.OnConnection(current.snapshot)
		current.snapshotMu.Unlock()
	}
}

func (r *Router) updateConnection(current *session, update func(*ConnectionSnapshot)) {
	current.snapshotMu.Lock()
	update(&current.snapshot)
	current.snapshot.UpdatedAt = time.Now()
	if r.cfg.OnConnection != nil {
		r.cfg.OnConnection(current.snapshot)
	}
	current.snapshotMu.Unlock()
}

func (current *session) connectionState() string {
	current.snapshotMu.Lock()
	defer current.snapshotMu.Unlock()
	return current.snapshot.State
}

func (r *Router) runSession(current *session, inbound InboundConnection) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.logger.Error("connection handler panic", "session_id", current.id, "panic", recovered)
		}
		current.stopFrom()
		current.conns.Close()
		if current.connectionState() != "failed" {
			r.updateConnection(current, func(s *ConnectionSnapshot) { s.State = "closed" })
		}
		r.mu.Lock()
		delete(r.active, current.id)
		if r.capacity != nil {
			<-r.capacity
		}
		remaining := len(r.active)
		if remaining == 0 {
			close(r.sessionsIdle)
		}
		r.mu.Unlock()
		r.logger.Debug("connection session finished", "session_id", current.id, "active_connections", remaining)
	}()

	destination := inbound.Destination()
	metadata := cloneMetadata(inbound.Metadata())
	identifier := metadata.Tags["traffic_identifier"]
	if strings.TrimSpace(identifier) == "" {
		identifier = destination.Host
	}
	r.updateConnection(current, func(s *ConnectionSnapshot) {
		s.Destination = destination
		s.Identifier = trafficIdentifier(identifier)
		s.Source = addrString(metadata.Source)
		s.Local = addrString(metadata.Local)
		if kind := metadata.Tags["connection_type"]; kind != "" {
			s.Type = kind
		}
	})
	if err := validateDestination(destination); err != nil {
		r.rejectSession(current, inbound, Rejection{Code: RejectInvalidDestination, Message: err.Error()})
		return
	}
	if err := validateMetadata(metadata); err != nil {
		r.rejectSession(current, inbound, Rejection{Code: RejectInvalidMetadata, Message: err.Error()})
		return
	}

	route := RouteContext{InboundID: r.cfg.Inbound.ID(), Destination: destination, Metadata: metadata}
	decision, err := r.cfg.Selector.Select(current.ctx, route)
	if err != nil {
		r.logger.Warn("route selection failed", "session_id", current.id, "error", err)
		r.rejectSession(current, inbound, Rejection{Code: RejectRouteFailed, Message: "no route is available"})
		return
	}
	outbound, found := r.outbound[decision.OutboundID]
	r.updateConnection(current, func(s *ConnectionSnapshot) {
		s.OutboundID = decision.OutboundID
		s.Route = decision.OutboundID
		s.State = "connecting"
	})
	if !found {
		r.logger.Warn("route selected unknown outbound", "session_id", current.id, "outbound_id", decision.OutboundID)
		r.rejectSession(current, inbound, Rejection{Code: RejectUnknownOutbound, Message: "selected outbound is unavailable"})
		return
	}
	r.logger.Info("route selected", "session_id", current.id, "outbound_id", decision.OutboundID, "network", destination.Network, "destination_host", destination.Host, "destination_port", destination.Port)

	dialStarted := time.Now()
	remote, err := outbound.Dial(current.ctx, DialRequest{Destination: destination, Metadata: metadata})
	dialDuration := time.Since(dialStarted)
	if err != nil {
		r.logger.Warn("outbound dial failed", "session_id", current.id, "outbound_id", decision.OutboundID, "network", destination.Network, "destination_host", destination.Host, "destination_port", destination.Port, "duration", dialDuration, "error", err)
		r.rejectSession(current, inbound, Rejection{Code: RejectDialFailed, Message: fmt.Sprintf("could not establish outbound connection: %v", err)})
		return
	}
	if remote == nil {
		r.rejectSession(current, inbound, Rejection{Code: RejectDialFailed, Message: "outbound returned no connection"})
		return
	}
	current.conns.setRight(remote)
	if err := inbound.Accept(current.ctx); err != nil {
		if isExpectedPeerDisconnect(err) {
			r.logger.Debug("inbound client disconnected before tunnel acceptance", "session_id", current.id, "outbound_id", decision.OutboundID, "outbound_dial_duration", dialDuration, "error", err)
		} else {
			r.logger.Warn("inbound acceptance failed", "session_id", current.id, "outbound_id", decision.OutboundID, "outbound_dial_duration", dialDuration, "error", err)
			r.updateConnection(current, func(s *ConnectionSnapshot) { s.State = "failed"; s.Error = err.Error() })
		}
		return
	}
	// Flush the protocol's success response before synchronously updating the
	// traffic observer. The observer may contend with other sessions while it
	// updates the bounded traffic history; that must not delay CONNECT clients.
	r.updateConnection(current, func(s *ConnectionSnapshot) { s.State = "relaying" })
	if err := relayPairWithActivity(current.ctx, current.conns, remote, r.cfg.CopyBufferSize, func(upload, download uint64) {
		r.updateConnection(current, func(snapshot *ConnectionSnapshot) {
			snapshot.UploadBytes += upload
			snapshot.DownloadBytes += download
		})
	}); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
		if isExpectedPeerDisconnect(err) {
			r.logger.Debug("stream relay ended after peer disconnect", "session_id", current.id, "error", err)
		} else {
			r.logger.Warn("stream relay ended with error", "session_id", current.id, "error", err)
			r.updateConnection(current, func(s *ConnectionSnapshot) { s.State = "failed"; s.Error = err.Error() })
		}
	}
}

// isExpectedPeerDisconnect recognizes socket aborts commonly produced when a
// browser cancels a request or closes a proxy connection. These are session
// teardown events, not router failures, and should not flood warning logs.
func isExpectedPeerDisconnect(err error) bool {
	if errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	if runtime.GOOS == "windows" {
		// Winsock codes are distinct from syscall's portable placeholder errno
		// values on Windows.
		return errno == 10053 || errno == 10054 || errno == 10058
	}
	return errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func addrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func trafficIdentifier(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func (r *Router) rejectSession(current *session, inbound InboundConnection, reason Rejection) {
	r.updateConnection(current, func(s *ConnectionSnapshot) { s.State = "failed"; s.Error = reason.Message })
	r.logger.Warn("connection rejected", "session_id", current.id, "reason", reason.Code, "message", reason.Message)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := inbound.Reject(ctx, reason); err != nil {
		r.logger.Debug("inbound rejection response failed", "session_id", current.id, "error", err)
	}
}

func (r *Router) rejectAndClose(inbound InboundConnection, reason Rejection) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := inbound.Reject(ctx, reason); err != nil {
		r.logger.Debug("inbound rejection response failed", "reason", reason.Code, "error", err)
	}
	_ = inbound.Close()
}

func validateDestination(destination Destination) error {
	if destination.Network != "tcp" {
		return fmt.Errorf("unsupported network %q", destination.Network)
	}
	if destination.Port == 0 {
		return errors.New("destination port must be between 1 and 65535")
	}
	host := strings.TrimSpace(destination.Host)
	if host == "" || host != destination.Host || strings.ContainsAny(host, " \t\r\n") {
		return errors.New("destination host is empty or malformed")
	}
	return nil
}

func validateMetadata(metadata ConnectionMetadata) error {
	if metadata.AcceptedAt.IsZero() {
		return errors.New("accepted timestamp is required")
	}
	for key, value := range metadata.Tags {
		if strings.TrimSpace(key) == "" || len(key) > 128 || len(value) > 1024 {
			return errors.New("connection metadata contains an invalid tag")
		}
	}
	return nil
}

func cloneMetadata(metadata ConnectionMetadata) ConnectionMetadata {
	if metadata.Tags != nil {
		cloned := make(map[string]string, len(metadata.Tags))
		for key, value := range metadata.Tags {
			cloned[key] = value
		}
		metadata.Tags = cloned
	}
	return metadata
}
