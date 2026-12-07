package packet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
)

var ErrClosed = errors.New("packet router is closed")

type RouterConfig struct {
	Inbound       Inbound
	Outbounds     []Outbound
	Selector      Selector
	Workers       int
	QueueSize     int
	MaxPacketSize int
}

type Router struct {
	cfg             RouterConfig
	logger          *slog.Logger
	outbounds       map[string]Outbound
	opMu            sync.Mutex
	mu              sync.Mutex
	started, closed bool
	ctx             context.Context
	cancel          context.CancelFunc
	queue           chan []byte
	wg              sync.WaitGroup
	shutdownDone    chan struct{}
	shutdownErr     error
}

func NewRouter(cfg RouterConfig, logger *slog.Logger) (*Router, error) {
	if cfg.Inbound == nil || cfg.Selector == nil || len(cfg.Outbounds) == 0 {
		return nil, errors.New("packet inbound, outbound, and selector are required")
	}
	if cfg.Workers == 0 {
		cfg.Workers = 64
	}
	if cfg.Workers < 1 {
		return nil, errors.New("packet worker count must be positive")
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 256
	}
	if cfg.QueueSize < 1 {
		return nil, errors.New("packet queue size must be positive")
	}
	if cfg.MaxPacketSize == 0 {
		cfg.MaxPacketSize = 65535
	}
	if cfg.MaxPacketSize < 20 || cfg.MaxPacketSize > 65535 {
		return nil, errors.New("maximum IP packet size must be between 20 and 65535")
	}
	if cfg.Inbound.ID() == "" {
		return nil, errors.New("packet inbound ID is required")
	}
	outbounds := make(map[string]Outbound, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		if o == nil || o.ID() == "" {
			return nil, errors.New("packet outbound ID is required")
		}
		if _, exists := outbounds[o.ID()]; exists {
			return nil, fmt.Errorf("duplicate packet outbound ID %q", o.ID())
		}
		outbounds[o.ID()] = o
	}
	if fixed, ok := cfg.Selector.(FixedSelector); ok {
		if _, exists := outbounds[fixed.OutboundID]; !exists {
			return nil, fmt.Errorf("packet selector references unknown outbound %q", fixed.OutboundID)
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Router{cfg: cfg, logger: logger.With("component", "packet_router"), outbounds: outbounds, queue: make(chan []byte, cfg.QueueSize), shutdownDone: make(chan struct{})}, nil
}

func (r *Router) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("packet router start context is required")
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	if r.closed {
		r.mu.Unlock()
		return ErrClosed
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	runCtx := r.ctx
	r.started = true
	r.mu.Unlock()
	stop := context.AfterFunc(ctx, r.cancel)
	defer stop()
	started := make([]Outbound, 0, len(r.cfg.Outbounds))
	for _, o := range r.cfg.Outbounds {
		if err := o.Start(runCtx); err != nil {
			r.cancel()
			cleanupErr := o.Close()
			cleanupErr = errors.Join(cleanupErr, r.cfg.Inbound.Close())
			for i := len(started) - 1; i >= 0; i-- {
				cleanupErr = errors.Join(cleanupErr, started[i].Close())
			}
			r.failedStart(errors.Join(fmt.Errorf("start packet outbound %q: %w", o.ID(), err), cleanupErr))
			return fmt.Errorf("start packet outbound %q: %w", o.ID(), err)
		}
		started = append(started, o)
	}
	for i := 0; i < r.cfg.Workers; i++ {
		r.wg.Add(1)
		go r.worker(runCtx)
	}
	if err := r.cfg.Inbound.Start(runCtx, r.accept); err != nil {
		r.cancel()
		cleanupErr := r.cfg.Inbound.Close()
		r.wg.Wait()
		for i := len(started) - 1; i >= 0; i-- {
			cleanupErr = errors.Join(cleanupErr, started[i].Close())
		}
		r.failedStart(errors.Join(fmt.Errorf("start packet inbound %q: %w", r.cfg.Inbound.ID(), err), cleanupErr))
		return fmt.Errorf("start packet inbound %q: %w", r.cfg.Inbound.ID(), err)
	}
	if err := runCtx.Err(); err != nil {
		cleanupErr := r.cfg.Inbound.Close()
		r.cancel()
		r.wg.Wait()
		for i := len(started) - 1; i >= 0; i-- {
			cleanupErr = errors.Join(cleanupErr, started[i].Close())
		}
		r.failedStart(errors.Join(err, cleanupErr))
		return fmt.Errorf("packet router startup canceled: %w", err)
	}
	go func() { <-runCtx.Done(); _ = r.Shutdown(context.Background()) }()
	r.logger.Info("packet router started", "inbound_id", r.cfg.Inbound.ID(), "outbound_count", len(r.outbounds))
	return nil
}

func (r *Router) failedStart(err error) {
	r.mu.Lock()
	r.closed = true
	r.shutdownErr = err
	close(r.shutdownDone)
	r.mu.Unlock()
}

func (r *Router) accept(ctx context.Context, data []byte) {
	if len(data) < 20 || len(data) > r.cfg.MaxPacketSize {
		r.logger.Debug("invalid IP packet dropped", "packet_size", len(data))
		return
	}
	packet := append([]byte(nil), data...)
	select {
	case r.queue <- packet:
	case <-r.ctx.Done():
	default:
		r.logger.Warn("packet queue full; dropping packet")
	}
	_ = ctx
}

func (r *Router) worker(ctx context.Context) {
	defer r.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-r.queue:
			metadata, err := ParseMetadata(data)
			if err != nil {
				r.logger.Debug("malformed IP packet dropped", "error", err)
				continue
			}
			id, err := r.cfg.Selector.Select(ctx, metadata)
			if err != nil {
				r.logger.Debug("packet route selection failed", "error", err)
				continue
			}
			out := r.outbounds[id]
			if out == nil {
				r.logger.Warn("packet route references unknown outbound", "outbound_id", id)
				continue
			}
			if err := out.ProcessPacket(ctx, data, func(writeCtx context.Context, response []byte) error {
				if len(response) > r.cfg.MaxPacketSize {
					return errors.New("outbound response packet exceeds configured maximum")
				}
				if _, err := ParseMetadata(response); err != nil {
					return fmt.Errorf("outbound returned invalid IP packet: %w", err)
				}
				return r.cfg.Inbound.WritePacket(writeCtx, response)
			}); err != nil && !errors.Is(err, context.Canceled) {
				r.logger.Debug("packet outbound failed", "outbound_id", id, "error", err)
			}
		}
	}
}

func (r *Router) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("packet router shutdown context is required")
	}
	r.mu.Lock()
	if r.started && !r.closed && r.cancel != nil {
		r.cancel()
	}
	r.mu.Unlock()
	r.opMu.Lock()
	defer r.opMu.Unlock()
	r.mu.Lock()
	if r.closed {
		done := r.shutdownDone
		r.mu.Unlock()
		select {
		case <-done:
			r.mu.Lock()
			err := r.shutdownErr
			r.mu.Unlock()
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		inboundErr := r.cfg.Inbound.Close()
		r.wg.Wait()
		errs := []error{inboundErr}
		for _, o := range r.cfg.Outbounds {
			if err := o.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		r.mu.Lock()
		r.shutdownErr = errors.Join(errs...)
		close(r.shutdownDone)
		r.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
		r.mu.Lock()
		err := r.shutdownErr
		r.mu.Unlock()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func ParseMetadata(packet []byte) (Metadata, error) {
	if len(packet) < 1 {
		return Metadata{}, errors.New("empty IP packet")
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return Metadata{}, errors.New("truncated IPv4 header")
		}
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl {
			return Metadata{}, errors.New("invalid IPv4 header length")
		}
		total := int(packet[2])<<8 | int(packet[3])
		if total < ihl || total > len(packet) {
			return Metadata{}, errors.New("invalid IPv4 total length")
		}
		src, ok := netip.AddrFromSlice(packet[12:16])
		if !ok {
			return Metadata{}, errors.New("invalid IPv4 source")
		}
		dst, ok := netip.AddrFromSlice(packet[16:20])
		if !ok {
			return Metadata{}, errors.New("invalid IPv4 destination")
		}
		return Metadata{Version: 4, Protocol: packet[9], Source: src, Destination: dst}, nil
	case 6:
		if len(packet) < 40 {
			return Metadata{}, errors.New("truncated IPv6 header")
		}
		payload := int(packet[4])<<8 | int(packet[5])
		if payload+40 > len(packet) {
			return Metadata{}, errors.New("invalid IPv6 payload length")
		}
		src, ok := netip.AddrFromSlice(packet[8:24])
		if !ok {
			return Metadata{}, errors.New("invalid IPv6 source")
		}
		dst, ok := netip.AddrFromSlice(packet[24:40])
		if !ok {
			return Metadata{}, errors.New("invalid IPv6 destination")
		}
		return Metadata{Version: 6, Protocol: packet[6], Source: src, Destination: dst}, nil
	default:
		return Metadata{}, errors.New("unsupported IP version")
	}
}
