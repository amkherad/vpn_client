// Package sshoutbound provides a pooled SSH TCP forwarding outbound.
package sshoutbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
	"vpn_client/routing"
)

const (
	MinHealthCheckInterval = 500 * time.Millisecond
	MaxConnections         = 10
	keepaliveRequest       = "keepalive@openssh.com"
)

type Config struct {
	ID, Host, Username, AuthMethod, Password, PrivateKey string
	Port                                                 uint16
	ConcurrentConnections                                int
	HealthCheckInterval                                  time.Duration
	ConnectTimeout                                       time.Duration
	KnownHostsFile                                       string
	Logger                                               *slog.Logger
}

type SlotStatus struct {
	Healthy bool `json:"healthy"`
	Active  int  `json:"active"`
}
type Status struct {
	ID        string       `json:"id"`
	Connected int          `json:"connected"`
	Desired   int          `json:"desired"`
	Slots     []SlotStatus `json:"slots"`
}

type Pool struct {
	cfg             Config
	logger          *slog.Logger
	mu              sync.Mutex
	slots           []*slot
	ctx             context.Context
	cancel          context.CancelFunc
	started, closed bool
	wg              sync.WaitGroup
	changed         chan struct{}
}
type slot struct {
	client    *ssh.Client
	healthy   atomic.Bool
	active    atomic.Int32
	dead      chan struct{}
	closeOnce sync.Once
}

func New(config Config) (*Pool, error) {
	config.ID = strings.TrimSpace(config.ID)
	config.Host = strings.TrimSpace(config.Host)
	config.Username = strings.TrimSpace(config.Username)
	if config.ID == "" || config.Host == "" || config.Port == 0 || config.Username == "" {
		return nil, errors.New("SSH ID, host, port, and username are required")
	}
	if config.ConcurrentConnections == 0 {
		config.ConcurrentConnections = 1
	}
	if config.ConcurrentConnections < 1 || config.ConcurrentConnections > MaxConnections {
		return nil, fmt.Errorf("SSH concurrent connections must be between 1 and %d", MaxConnections)
	}
	if config.HealthCheckInterval == 0 {
		config.HealthCheckInterval = 5 * time.Second
	}
	if config.HealthCheckInterval < MinHealthCheckInterval {
		return nil, errors.New("SSH health check interval must be at least 500ms")
	}
	if config.ConnectTimeout <= 0 {
		config.ConnectTimeout = 10 * time.Second
	}
	if config.AuthMethod != "password" && config.AuthMethod != "private_key" && config.AuthMethod != "private_key_file" && config.AuthMethod != "agent" {
		return nil, errors.New("SSH authentication method must be password, private_key, private_key_file, or agent")
	}
	if config.AuthMethod == "password" && config.Password == "" {
		return nil, errors.New("SSH password is required")
	}
	if config.AuthMethod == "private_key" && config.PrivateKey == "" {
		return nil, errors.New("SSH private key is required")
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("component", "ssh_outbound", "outbound_id", config.ID)
	logger.Debug("SSH outbound configured",
		"server_host", config.Host,
		"server_port", config.Port,
		"auth_method", config.AuthMethod,
		"desired_connections", config.ConcurrentConnections,
		"health_check_interval", config.HealthCheckInterval,
		"connect_timeout", config.ConnectTimeout,
		"known_hosts_file_configured", config.KnownHostsFile != "")
	return &Pool{cfg: config, logger: logger, changed: make(chan struct{}, 1)}, nil
}

func (p *Pool) ID() string { return p.cfg.ID }

// TransportHost returns the configured SSH server host so packet inbound
// setup can preserve a route around the tunnel endpoint before installing a
// full-tunnel route.
func (p *Pool) TransportHost() string { return p.cfg.Host }

func (p *Pool) hostKeyCallback() (ssh.HostKeyCallback, error) {
	path := p.cfg.KnownHostsFile
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".ssh", "known_hosts")
	}
	callback, err := knownhosts.New(path)
	if err != nil {
		p.logger.Warn("failed to load SSH known hosts", "path", path, "error", err)
		return nil, fmt.Errorf("load SSH known_hosts (%s): %w", path, err)
	}
	p.logger.Debug("loaded SSH known hosts", "path", path)
	return callback, nil
}

func (p *Pool) auth() ([]ssh.AuthMethod, func(), error) {
	if p.cfg.AuthMethod == "password" {
		p.logger.Debug("prepared SSH password authentication")
		return []ssh.AuthMethod{ssh.Password(p.cfg.Password)}, func() {}, nil
	}
	if p.cfg.AuthMethod == "agent" {
		p.logger.Debug("connecting to SSH agent")
		conn, err := dialAgent()
		if err != nil {
			p.logger.Warn("could not connect to SSH agent", "error", err)
			return nil, nil, err
		}
		p.logger.Debug("connected to SSH agent")
		client := agent.NewClient(conn)
		return []ssh.AuthMethod{ssh.PublicKeysCallback(client.Signers)}, func() { _ = conn.Close() }, nil
	}
	if p.cfg.AuthMethod == "private_key_file" && strings.TrimSpace(p.cfg.PrivateKey) == "" {
		p.logger.Debug("loading default SSH private keys", "directory", "~/.ssh")
		methods, cleanup, err := defaultPrivateKeyAuth()
		if err != nil {
			p.logger.Warn("could not load default SSH private keys", "error", err)
		} else {
			p.logger.Debug("loaded default SSH private keys", "key_count", len(methods))
		}
		return methods, cleanup, err
	}
	p.logger.Debug("parsing configured SSH private key", "auth_method", p.cfg.AuthMethod)
	signer, err := parsePrivateKey(p.cfg.PrivateKey)
	if err != nil {
		p.logger.Warn("could not parse configured SSH private key", "error", err)
		return nil, nil, err
	}
	p.logger.Debug("parsed configured SSH private key", "key_type", signer.PublicKey().Type())
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, func() {}, nil
}

func parsePrivateKey(raw string) (ssh.Signer, error) {
	privateKey := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF"))
	if strings.HasPrefix(privateKey, "PuTTY-User-Key-File-") {
		return nil, errors.New("PuTTY .ppk keys are not supported; convert the key to OpenSSH format with PuTTYgen and select the converted private key")
	}
	if strings.HasPrefix(privateKey, "ssh-") || strings.HasPrefix(privateKey, "ecdsa-") || strings.HasPrefix(privateKey, "sk-") {
		return nil, errors.New("an SSH public key was provided; select the matching private key file or paste its private key contents")
	}
	signer, err := ssh.ParsePrivateKey([]byte(privateKey))
	if err != nil {
		if strings.Contains(err.Error(), "no key found") {
			return nil, errors.New("parse SSH private key: no OpenSSH or PEM private key block found; check that the complete private key, including its BEGIN/END lines, was selected")
		}
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	return signer, nil
}

func defaultPrivateKeyAuth() ([]ssh.AuthMethod, func(), error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, fmt.Errorf("locate default SSH private keys: %w", err)
	}
	var methods []ssh.AuthMethod
	var failures []error
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		path := filepath.Join(home, ".ssh", name)
		contents, readErr := os.ReadFile(path)
		if readErr != nil {
			if !errors.Is(readErr, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("read %s: %w", path, readErr))
			}
			continue
		}
		signer, parseErr := parsePrivateKey(string(contents))
		if parseErr != nil {
			failures = append(failures, fmt.Errorf("load %s: %w", path, parseErr))
			continue
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if len(methods) == 0 {
		if len(failures) > 0 {
			return nil, nil, fmt.Errorf("no usable default SSH private key found in ~/.ssh (checked id_ed25519, id_ecdsa, id_rsa): %w", errors.Join(failures...))
		}
		return nil, nil, errors.New("no default SSH private key found; add ~/.ssh/id_ed25519, ~/.ssh/id_ecdsa, or ~/.ssh/id_rsa, or choose a key file")
	}
	return methods, func() {}, nil
}

func (p *Pool) dialClient(ctx context.Context) (*slot, error) {
	startedAt := time.Now()
	addr := net.JoinHostPort(p.cfg.Host, fmt.Sprint(p.cfg.Port))
	p.logger.Debug("starting SSH transport connection", "server", addr, "timeout", p.cfg.ConnectTimeout)
	callback, err := p.hostKeyCallback()
	if err != nil {
		return nil, err
	}
	auth, closeAgent, err := p.auth()
	if err != nil {
		return nil, err
	}
	defer closeAgent()
	dialer := net.Dialer{Timeout: p.cfg.ConnectTimeout}
	tcpStartedAt := time.Now()
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		p.logger.Warn("SSH TCP connection failed", "server", addr, "duration", time.Since(tcpStartedAt), "error", err)
		return nil, fmt.Errorf("connect SSH server: %w", err)
	}
	p.logger.Debug("SSH TCP connection established", "server", addr, "duration", time.Since(tcpStartedAt))
	_ = raw.SetDeadline(time.Now().Add(p.cfg.ConnectTimeout))
	handshakeStartedAt := time.Now()
	clientConn, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: p.cfg.Username, Auth: auth, HostKeyCallback: callback, Timeout: p.cfg.ConnectTimeout})
	if err != nil {
		_ = raw.Close()
		p.logger.Warn("SSH handshake failed", "server", addr, "duration", time.Since(handshakeStartedAt), "total_duration", time.Since(startedAt), "error", err)
		return nil, fmt.Errorf("SSH handshake: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	s := &slot{client: ssh.NewClient(clientConn, chans, reqs), dead: make(chan struct{})}
	s.healthy.Store(true)
	p.logger.Info("SSH transport connected", "server", addr, "duration", time.Since(startedAt))
	return s, nil
}

func (p *Pool) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("SSH start context is required")
	}
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	if p.closed {
		p.mu.Unlock()
		return errors.New("SSH pool is closed")
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	lifetime := p.ctx
	p.started = true
	p.mu.Unlock()
	p.logger.Info("starting SSH outbound", "server_host", p.cfg.Host, "server_port", p.cfg.Port, "desired_connections", p.cfg.ConcurrentConnections)
	stop := context.AfterFunc(ctx, p.cancel)
	defer stop()
	var firstErr error
	for i := 0; i < p.cfg.ConcurrentConnections; i++ {
		p.logger.Debug("establishing SSH pool connection", "slot", i+1, "desired_connections", p.cfg.ConcurrentConnections)
		s, err := p.dialClient(ctx)
		if err == nil {
			p.add(s)
			p.logger.Debug("SSH pool connection added", "slot", i+1, "connected", p.Status().Connected)
		} else if firstErr == nil {
			firstErr = err
			p.logger.Warn("SSH pool connection attempt failed", "slot", i+1, "error", err)
		} else {
			p.logger.Warn("SSH pool connection attempt failed", "slot", i+1, "error", err)
		}
	}
	if p.Status().Connected == 0 {
		p.mu.Lock()
		p.started = false
		p.mu.Unlock()
		p.cancel()
		p.logger.Error("SSH outbound startup failed: no transport connections were established", "error", firstErr)
		return fmt.Errorf("could not establish any SSH connection: %w", firstErr)
	}
	if connected := p.Status().Connected; connected < p.cfg.ConcurrentConnections {
		p.logger.Warn("SSH outbound started with fewer connections than configured", "connected", connected, "desired_connections", p.cfg.ConcurrentConnections)
	}
	p.wg.Add(1)
	go p.supervise(lifetime)
	p.logger.Info("SSH outbound started", "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections)
	return nil
}

func (p *Pool) add(s *slot) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = s.client.Close()
		return
	}
	p.slots = append(p.slots, s)
	p.mu.Unlock()
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *Pool) supervise(ctx context.Context) {
	defer p.wg.Done()
	p.logger.Debug("SSH health supervisor started", "interval", p.cfg.HealthCheckInterval)
	ticker := time.NewTicker(p.cfg.HealthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			p.logger.Debug("SSH health supervisor stopped", "error", ctx.Err())
			return
		case <-ticker.C:
			p.logger.Debug("SSH health check tick", "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections)
			p.checkAndRefill(ctx)
		}
	}
}

func (p *Pool) checkAndRefill(ctx context.Context) {
	p.mu.Lock()
	slots := append([]*slot(nil), p.slots...)
	p.mu.Unlock()
	p.logger.Debug("checking SSH transport health", "pool_connections", len(slots))
	type probeResult struct {
		s   *slot
		err error
	}
	results := make(chan probeResult, len(slots))
	pending := make(map[*slot]struct{}, len(slots))
	for _, s := range slots {
		if !s.healthy.Load() {
			continue
		}
		pending[s] = struct{}{}
		go func(s *slot) {
			startedAt := time.Now()
			_, _, err := s.client.SendRequest(keepaliveRequest, true, nil)
			if err == nil {
				p.logger.Debug("SSH transport health check succeeded", "duration", time.Since(startedAt), "active_channels", s.active.Load())
			} else {
				p.logger.Warn("SSH transport health check failed", "duration", time.Since(startedAt), "active_channels", s.active.Load(), "error", err)
			}
			results <- probeResult{s: s, err: err}
		}(s)
	}
	if len(pending) > 0 {
		// Probe all transports against one shared deadline. A serial timeout per
		// slot could leave a hung primary active while the other slots are checked.
		timer := time.NewTimer(p.cfg.HealthCheckInterval)
		defer timer.Stop()
		for len(pending) > 0 {
			select {
			case result := <-results:
				if _, waiting := pending[result.s]; !waiting {
					continue
				}
				delete(pending, result.s)
				if result.err != nil {
					p.markDead(result.s)
				}
			case <-timer.C:
				p.logger.Warn("SSH transport health check timed out", "pending_connections", len(pending), "timeout", p.cfg.HealthCheckInterval)
				for s := range pending {
					p.markDead(s)
				}
				pending = nil
			case <-ctx.Done():
				return
			}
		}
	}
	for p.Status().Connected < p.cfg.ConcurrentConnections {
		p.logger.Debug("replenishing SSH connection pool", "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections)
		s, err := p.dialClient(ctx)
		if err != nil {
			p.logger.Warn("SSH connection pool refill failed", "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections, "error", err)
			return
		}
		p.add(s)
		p.logger.Info("SSH connection pool refilled", "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections)
	}
}

func (p *Pool) markDead(s *slot) {
	active := s.active.Load()
	s.closeOnce.Do(func() { s.healthy.Store(false); close(s.dead); _ = s.client.Close() })
	p.mu.Lock()
	for i, current := range p.slots {
		if current == s {
			p.slots = append(p.slots[:i], p.slots[i+1:]...)
			break
		}
	}
	p.mu.Unlock()
	p.logger.Warn("SSH transport marked unhealthy and removed from pool", "active_channels", active, "connected", p.Status().Connected, "desired_connections", p.cfg.ConcurrentConnections)
}

func (p *Pool) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("SSH dial context is required")
	}
	if request.Destination.Network != "tcp" || request.Destination.Host == "" || request.Destination.Port == 0 {
		return nil, errors.New("SSH outbound supports valid TCP destinations only")
	}
	addr := net.JoinHostPort(request.Destination.Host, fmt.Sprint(request.Destination.Port))
	dialStartedAt := time.Now()
	p.logger.Debug("opening SSH destination channel", "destination", addr, "network", request.Destination.Network)
	// Keep the first healthy slot as the active transport. The remaining slots
	// stay idle as standbys and are selected only after the active slot becomes
	// unhealthy. A destination-specific channel-open error must not trigger a
	// switch or mark an otherwise healthy SSH transport dead.
	var dialErrors []error
	for {
		p.mu.Lock()
		var active *slot
		for _, s := range p.slots {
			if s.healthy.Load() {
				active = s
				break
			}
		}
		if active != nil {
			active.active.Add(1)
		}
		p.mu.Unlock()
		if active == nil {
			p.logger.Warn("SSH destination dial has no healthy transport", "destination", addr, "pool_connections", p.Status().Connected)
			break
		}
		p.logger.Debug("selected SSH transport for destination", "destination", addr, "active_channels", active.active.Load(), "healthy_connections", p.Status().Connected)
		result := make(chan struct {
			conn net.Conn
			err  error
		})
		go func() {
			c, e := active.client.Dial("tcp", addr)
			// A completed open after cancellation or transport shutdown has no
			// caller left to own it, so close it here instead of leaking a channel.
			if e == nil && (!active.healthy.Load() || ctx.Err() != nil) {
				_ = c.Close()
				c = nil
				if ctx.Err() != nil {
					e = ctx.Err()
				} else {
					e = errors.New("SSH connection closed while opening destination")
				}
			}
			response := struct {
				conn net.Conn
				err  error
			}{c, e}
			select {
			case result <- response:
			case <-ctx.Done():
				if response.conn != nil {
					_ = response.conn.Close()
				}
			}
		}()
		select {
		case r := <-result:
			if ctx.Err() != nil {
				if r.conn != nil {
					_ = r.conn.Close()
				}
				active.active.Add(-1)
				return nil, ctx.Err()
			}
			if r.err == nil {
				p.logger.Debug("SSH destination channel opened", "destination", addr, "duration", time.Since(dialStartedAt), "active_channels", active.active.Load())
				return &trackedConn{Conn: r.conn, release: func() { active.active.Add(-1) }}, nil
			}
			active.active.Add(-1)
			if active.healthy.Load() {
				p.logger.Warn("SSH destination channel open failed on healthy transport", "destination", addr, "duration", time.Since(dialStartedAt), "error", r.err)
				return nil, fmt.Errorf("SSH transport %q failed to open %s: %w", p.cfg.ID, addr, r.err)
			}
			p.logger.Warn("SSH transport failed while opening destination; trying standby", "destination", addr, "error", r.err)
			dialErrors = append(dialErrors, fmt.Errorf("SSH transport %q became unhealthy: %w", p.cfg.ID, r.err))
		case <-active.dead:
			active.active.Add(-1)
			p.logger.Warn("selected SSH transport became unhealthy while opening destination", "destination", addr)
			dialErrors = append(dialErrors, errors.New("SSH transport became unavailable while opening destination"))
		case <-ctx.Done():
			active.active.Add(-1)
			return nil, ctx.Err()
		}
	}
	if len(dialErrors) > 0 {
		p.logger.Error("all SSH transports failed to open destination", "destination", addr, "duration", time.Since(dialStartedAt), "failure_count", len(dialErrors))
		return nil, fmt.Errorf("all available SSH connections failed to open %s: %w", addr, errors.Join(dialErrors...))
	}
	p.logger.Warn("SSH destination dial has no healthy transport", "destination", addr)
	return nil, errors.New("no healthy SSH connection is available")
}

// OpenTunnelChannel opens OpenSSH's layer-3 tun@openssh.com channel on the
// healthiest active SSH transport. The returned channel carries complete IP
// packets using OpenSSH's packet framing. unit may be -1 to let the server
// choose an interface number.
func (p *Pool) OpenTunnelChannel(ctx context.Context, unit int) (io.ReadWriteCloser, error) {
	if ctx == nil {
		return nil, errors.New("SSH tunnel context is required")
	}
	if unit < -1 || unit > 0x7fffffff {
		return nil, errors.New("SSH tunnel unit must be -1 or between 0 and 2147483647")
	}
	var candidates []*slot
	p.mu.Lock()
	for _, candidate := range p.slots {
		if candidate.healthy.Load() {
			candidates = append(candidates, candidate)
		}
	}
	p.mu.Unlock()
	if len(candidates) == 0 {
		p.logger.Warn("cannot open SSH packet tunnel: no healthy transport")
		return nil, errors.New("no healthy SSH connection is available for packet tunnel")
	}
	channelData := make([]byte, 8)
	binary.BigEndian.PutUint32(channelData[0:4], 1) // SSH_TUNMODE_POINTTOPOINT
	if unit < 0 {
		unit = 0x7fffffff
	}
	binary.BigEndian.PutUint32(channelData[4:8], uint32(unit))
	var failures []error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		startedAt := time.Now()
		p.logger.Debug("opening OpenSSH packet tunnel channel", "tunnel_unit", unit, "active_channels", candidate.active.Load())
		result := make(chan struct {
			channel ssh.Channel
			err     error
		}, 1)
		go func(s *slot) {
			channel, requests, err := s.client.OpenChannel("tun@openssh.com", channelData)
			if err == nil {
				go ssh.DiscardRequests(requests)
			}
			result <- struct {
				channel ssh.Channel
				err     error
			}{channel, err}
		}(candidate)
		select {
		case opened := <-result:
			if opened.err == nil {
				if ctx.Err() != nil || !candidate.healthy.Load() {
					_ = opened.channel.Close()
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					failures = append(failures, errors.New("SSH transport became unhealthy while opening packet tunnel"))
					continue
				}
				candidate.active.Add(1)
				p.logger.Info("OpenSSH packet tunnel channel opened", "tunnel_unit", unit, "duration", time.Since(startedAt))
				return &trackedTunnel{ReadWriteCloser: opened.channel, release: func() { candidate.active.Add(-1) }}, nil
			}
			p.logger.Warn("failed to open OpenSSH packet tunnel channel", "tunnel_unit", unit, "duration", time.Since(startedAt), "error", opened.err)
			failures = append(failures, fmt.Errorf("open tun@openssh.com on SSH transport %q: %w", p.cfg.ID, opened.err))
		case <-candidate.dead:
			failures = append(failures, errors.New("SSH transport became unhealthy while opening packet tunnel"))
		case <-ctx.Done():
			go func() {
				opened := <-result
				if opened.channel != nil {
					_ = opened.channel.Close()
				}
			}()
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("could not open OpenSSH packet tunnel: %w", errors.Join(failures...))
}

type trackedTunnel struct {
	io.ReadWriteCloser
	once    sync.Once
	release func()
}

func (c *trackedTunnel) Close() error {
	err := c.ReadWriteCloser.Close()
	c.once.Do(c.release)
	return err
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

func (c *trackedConn) CloseWrite() error {
	closeWriter, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("underlying SSH channel does not support half-close")
	}
	return closeWriter.CloseWrite()
}

func (p *Pool) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Status{ID: p.cfg.ID, Desired: p.cfg.ConcurrentConnections}
	for _, s := range p.slots {
		healthy := s.healthy.Load()
		if healthy {
			st.Connected++
		}
		st.Slots = append(st.Slots, SlotStatus{Healthy: healthy, Active: int(s.active.Load())})
	}
	return st
}

func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.logger.Info("closing SSH outbound", "connected", len(p.slots))
	p.closed = true
	if p.cancel != nil {
		p.cancel()
	}
	slots := append([]*slot(nil), p.slots...)
	p.slots = nil
	p.mu.Unlock()
	for _, s := range slots {
		p.logger.Debug("closing SSH transport", "active_channels", s.active.Load(), "healthy", s.healthy.Load())
		s.closeOnce.Do(func() { s.healthy.Store(false); close(s.dead); _ = s.client.Close() })
	}
	p.wg.Wait()
	p.logger.Info("SSH outbound closed")
	return nil
}
