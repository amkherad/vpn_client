// Package sshoutbound provides a pooled SSH TCP forwarding outbound.
package sshoutbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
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
	if config.AuthMethod != "password" && config.AuthMethod != "private_key" {
		return nil, errors.New("SSH authentication method must be password or private_key")
	}
	if config.AuthMethod == "password" && config.Password == "" {
		return nil, errors.New("SSH password is required")
	}
	if config.AuthMethod == "private_key" && config.PrivateKey == "" {
		return nil, errors.New("SSH private key is required")
	}
	return &Pool{cfg: config, changed: make(chan struct{}, 1)}, nil
}

func (p *Pool) ID() string { return p.cfg.ID }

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
		return nil, fmt.Errorf("load SSH known_hosts (%s): %w", path, err)
	}
	return callback, nil
}

func (p *Pool) auth() ([]ssh.AuthMethod, error) {
	if p.cfg.AuthMethod == "password" {
		return []ssh.AuthMethod{ssh.Password(p.cfg.Password)}, nil
	}
	signer, err := ssh.ParsePrivateKey([]byte(p.cfg.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

func (p *Pool) dialClient(ctx context.Context) (*slot, error) {
	callback, err := p.hostKeyCallback()
	if err != nil {
		return nil, err
	}
	auth, err := p.auth()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(p.cfg.Host, fmt.Sprint(p.cfg.Port))
	dialer := net.Dialer{Timeout: p.cfg.ConnectTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect SSH server: %w", err)
	}
	_ = raw.SetDeadline(time.Now().Add(p.cfg.ConnectTimeout))
	clientConn, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: p.cfg.Username, Auth: auth, HostKeyCallback: callback, Timeout: p.cfg.ConnectTimeout})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("SSH handshake: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	s := &slot{client: ssh.NewClient(clientConn, chans, reqs), dead: make(chan struct{})}
	s.healthy.Store(true)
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
	stop := context.AfterFunc(ctx, p.cancel)
	defer stop()
	var firstErr error
	for i := 0; i < p.cfg.ConcurrentConnections; i++ {
		s, err := p.dialClient(ctx)
		if err == nil {
			p.add(s)
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if p.Status().Connected == 0 {
		p.mu.Lock()
		p.started = false
		p.mu.Unlock()
		p.cancel()
		return fmt.Errorf("could not establish any SSH connection: %w", firstErr)
	}
	p.wg.Add(1)
	go p.supervise(lifetime)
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
	ticker := time.NewTicker(p.cfg.HealthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.checkAndRefill(ctx)
		}
	}
}

func (p *Pool) checkAndRefill(ctx context.Context) {
	p.mu.Lock()
	slots := append([]*slot(nil), p.slots...)
	p.mu.Unlock()
	for _, s := range slots {
		if !s.healthy.Load() {
			continue
		}
		result := make(chan error, 1)
		go func() { _, _, err := s.client.SendRequest(keepaliveRequest, true, nil); result <- err }()
		timer := time.NewTimer(p.cfg.HealthCheckInterval / 2)
		select {
		case err := <-result:
			timer.Stop()
			if err != nil {
				p.markDead(s)
			}
		case <-timer.C:
			p.markDead(s)
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
	for p.Status().Connected < p.cfg.ConcurrentConnections {
		s, err := p.dialClient(ctx)
		if err != nil {
			return
		}
		p.add(s)
	}
}

func (p *Pool) markDead(s *slot) {
	s.closeOnce.Do(func() { s.healthy.Store(false); close(s.dead); _ = s.client.Close() })
	p.mu.Lock()
	for i, current := range p.slots {
		if current == s {
			p.slots = append(p.slots[:i], p.slots[i+1:]...)
			break
		}
	}
	p.mu.Unlock()
}

func (p *Pool) Dial(ctx context.Context, request routing.DialRequest) (net.Conn, error) {
	if request.Destination.Network != "tcp" || request.Destination.Host == "" || request.Destination.Port == 0 {
		return nil, errors.New("SSH outbound supports valid TCP destinations only")
	}
	addr := net.JoinHostPort(request.Destination.Host, fmt.Sprint(request.Destination.Port))
	for attempt := 0; attempt < p.cfg.ConcurrentConnections; attempt++ {
		p.mu.Lock()
		var best *slot
		for _, s := range p.slots {
			if s.healthy.Load() && (best == nil || s.active.Load() < best.active.Load()) {
				best = s
			}
		}
		if best != nil {
			best.active.Add(1)
		}
		p.mu.Unlock()
		if best == nil {
			return nil, errors.New("no healthy SSH connection is available")
		}
		result := make(chan struct {
			conn net.Conn
			err  error
		}, 1)
		go func() {
			c, e := best.client.Dial("tcp", addr)
			result <- struct {
				conn net.Conn
				err  error
			}{c, e}
		}()
		select {
		case r := <-result:
			if r.err == nil {
				return &trackedConn{Conn: r.conn, release: func() { best.active.Add(-1) }}, nil
			}
			best.active.Add(-1)
			p.markDead(best)
		case <-best.dead:
			best.active.Add(-1)
		case <-ctx.Done():
			best.active.Add(-1)
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("all SSH connections failed to open the destination")
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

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
	p.closed = true
	if p.cancel != nil {
		p.cancel()
	}
	slots := append([]*slot(nil), p.slots...)
	p.slots = nil
	p.mu.Unlock()
	for _, s := range slots {
		s.closeOnce.Do(func() { s.healthy.Store(false); close(s.dead); _ = s.client.Close() })
	}
	p.wg.Wait()
	return nil
}
