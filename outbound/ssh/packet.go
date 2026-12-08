package sshoutbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"vpn_client/routing/packet"
)

const (
	defaultTunnelReconnectInterval = time.Second
	maxPacketTunnelFrame           = 65539
)

// PacketConfig controls the OpenSSH tun@openssh.com packet outbound. The SSH
// server must permit point-to-point tunnel forwarding (PermitTunnel point-to-point)
// and configure forwarding/routing for the allocated remote tun interface.
type PacketConfig struct {
	ID                string
	Unit              int
	ReconnectInterval time.Duration
}

// PacketOutbound carries whole IPv4/IPv6 datagrams over OpenSSH's native layer-3
// tunnel channel. It is independent from Pool.Dial, which remains the stream
// outbound used by the TCP bridge adapter.
type PacketOutbound struct {
	cfg    PacketConfig
	pool   *Pool
	logger *slog.Logger

	mu      sync.RWMutex
	writeMu sync.Mutex
	flowsMu sync.Mutex
	flows   map[string]packetFlow
	conn    io.ReadWriteCloser
	cancel  context.CancelFunc
	started bool
	closed  bool
	wg      sync.WaitGroup
}

type packetFlow struct {
	ctx     context.Context
	write   packet.Writer
	updated time.Time
}

func NewPacketOutbound(config PacketConfig, pool *Pool, logger *slog.Logger) (*PacketOutbound, error) {
	if config.ID == "" || pool == nil {
		return nil, errors.New("SSH packet outbound ID and SSH pool are required")
	}
	if config.Unit < -1 || config.Unit > 0x7fffffff {
		return nil, errors.New("SSH packet tunnel unit must be -1 or between 0 and 2147483647")
	}
	if config.ReconnectInterval == 0 {
		config.ReconnectInterval = defaultTunnelReconnectInterval
	}
	if config.ReconnectInterval < 500*time.Millisecond {
		return nil, errors.New("SSH packet tunnel reconnect interval must be at least 500ms")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &PacketOutbound{cfg: config, pool: pool, logger: logger.With("component", "ssh_packet_outbound"), flows: make(map[string]packetFlow)}, nil
}

func (o *PacketOutbound) ID() string { return o.cfg.ID }

func (o *PacketOutbound) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("SSH packet outbound start context is required")
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return errors.New("SSH packet outbound is closed")
	}
	if o.started {
		o.mu.Unlock()
		return nil
	}
	o.mu.Unlock()
	channel, err := o.pool.OpenTunnelChannel(ctx, o.cfg.Unit)
	if err != nil {
		return fmt.Errorf("start OpenSSH packet tunnel: %w (check that the server permits PermitTunnel point-to-point)", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		cancel()
		_ = channel.Close()
		return errors.New("SSH packet outbound was closed during startup")
	}
	if err := ctx.Err(); err != nil {
		o.mu.Unlock()
		cancel()
		_ = channel.Close()
		return err
	}
	o.conn, o.cancel, o.started = channel, cancel, true
	o.wg.Add(1)
	o.mu.Unlock()
	go o.supervise(runCtx)
	o.logger.Info("SSH native packet tunnel started", "outbound_id", o.cfg.ID, "unit", o.cfg.Unit)
	return nil
}

func (o *PacketOutbound) supervise(ctx context.Context) {
	defer o.wg.Done()
	for ctx.Err() == nil {
		o.mu.RLock()
		channel := o.conn
		o.mu.RUnlock()
		if channel == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(o.cfg.ReconnectInterval):
			}
			opened, err := o.pool.OpenTunnelChannel(ctx, o.cfg.Unit)
			if err != nil {
				o.logger.Warn("SSH native packet tunnel reconnect failed", "outbound_id", o.cfg.ID, "error", err)
				continue
			}
			o.mu.Lock()
			if o.closed || ctx.Err() != nil {
				o.mu.Unlock()
				_ = opened.Close()
				return
			}
			o.conn = opened
			o.mu.Unlock()
			channel = opened
			o.logger.Info("SSH native packet tunnel reconnected", "outbound_id", o.cfg.ID)
		}
		if err := o.readPackets(ctx, channel); err != nil && ctx.Err() == nil {
			o.logger.Warn("SSH native packet tunnel stopped; reconnecting", "outbound_id", o.cfg.ID, "error", err)
		}
		o.mu.Lock()
		if o.conn == channel {
			o.conn = nil
		}
		o.mu.Unlock()
		_ = channel.Close()
	}
}

func (o *PacketOutbound) readPackets(ctx context.Context, channel io.Reader) error {
	var frame [8]byte
	for {
		if _, err := io.ReadFull(channel, frame[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(frame[:4])
		family := binary.BigEndian.Uint32(frame[4:8])
		if length < 24 || length > maxPacketTunnelFrame {
			return fmt.Errorf("invalid OpenSSH tunnel packet length %d", length)
		}
		data := make([]byte, int(length)-4)
		if _, err := io.ReadFull(channel, data); err != nil {
			return err
		}
		if family != 2 && family != 24 {
			return fmt.Errorf("unsupported OpenSSH tunnel address family %d", family)
		}
		metadata, err := packet.ParseMetadata(data)
		if err != nil {
			o.logger.Debug("discarding invalid packet from SSH tunnel", "error", err)
			continue
		}
		if (family == 2 && metadata.Version != 4) || (family == 24 && metadata.Version != 6) {
			o.logger.Debug("discarding SSH tunnel packet with mismatched address family")
			continue
		}
		key, err := packetResponseKey(data)
		if err != nil {
			continue
		}
		o.flowsMu.Lock()
		flow, exists := o.flows[key]
		if exists && (flow.ctx.Err() != nil || time.Since(flow.updated) > 2*time.Minute) {
			delete(o.flows, key)
			exists = false
		}
		o.flowsMu.Unlock()
		if exists {
			if err := flow.write(ctx, data); err != nil && ctx.Err() == nil {
				o.logger.Debug("write packet response to TUN inbound failed", "error", err)
			}
		}
	}
}

func (o *PacketOutbound) ProcessPacket(ctx context.Context, data []byte, write packet.Writer) error {
	if ctx == nil || write == nil {
		return errors.New("SSH packet context and response writer are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := packet.ParseMetadata(data); err != nil {
		return fmt.Errorf("invalid IP packet: %w", err)
	}
	key, err := reversePacketKey(data)
	if err != nil {
		return err
	}
	o.mu.RLock()
	channel, started, closed := o.conn, o.started, o.closed
	o.mu.RUnlock()
	if !started || closed || channel == nil {
		return errors.New("SSH native packet tunnel is not connected")
	}
	o.flowsMu.Lock()
	if len(o.flows) > 16384 {
		for key, flow := range o.flows {
			if flow.ctx.Err() != nil || time.Since(flow.updated) > 2*time.Minute {
				delete(o.flows, key)
			}
		}
	}
	o.flows[key] = packetFlow{ctx: ctx, write: write, updated: time.Now()}
	o.flowsMu.Unlock()
	family, err := packetAddressFamily(data)
	if err != nil {
		return err
	}
	frame := make([]byte, 8+len(data))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(data)+4))
	binary.BigEndian.PutUint32(frame[4:8], family)
	copy(frame[8:], data)
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	o.mu.RLock()
	channel = o.conn
	o.mu.RUnlock()
	if channel == nil {
		return errors.New("SSH native packet tunnel disconnected before packet write")
	}
	for len(frame) > 0 {
		n, writeErr := channel.Write(frame)
		if writeErr != nil {
			return fmt.Errorf("write packet to OpenSSH tunnel: %w", writeErr)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func packetAddressFamily(data []byte) (uint32, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return 0, err
	}
	if metadata.Version == 4 {
		return 2, nil // AF_INET
	}
	return 24, nil // AF_INET6
}

func packetResponseKey(data []byte) (string, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return "", err
	}
	offset, protocol, err := sshTransportOffset(data, metadata.Version)
	if err != nil {
		return "", err
	}
	srcPort, dstPort := uint16(0), uint16(0)
	if (protocol == 6 || protocol == 17) && len(data) >= offset+4 {
		srcPort = binary.BigEndian.Uint16(data[offset : offset+2])
		dstPort = binary.BigEndian.Uint16(data[offset+2 : offset+4])
	} else if (protocol == 1 || protocol == 58) && len(data) >= offset+8 {
		srcPort = binary.BigEndian.Uint16(data[offset+4 : offset+6])
		dstPort = binary.BigEndian.Uint16(data[offset+6 : offset+8])
	}
	return metadata.Source.String() + ":" + itoa16(srcPort) + ">" + metadata.Destination.String() + ":" + itoa16(dstPort) + "/" + string(rune(protocol)), nil
}

func reversePacketKey(data []byte) (string, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return "", err
	}
	offset, protocol, err := sshTransportOffset(data, metadata.Version)
	if err != nil {
		return "", err
	}
	srcPort, dstPort := uint16(0), uint16(0)
	if (protocol == 6 || protocol == 17) && len(data) >= offset+4 {
		srcPort = binary.BigEndian.Uint16(data[offset : offset+2])
		dstPort = binary.BigEndian.Uint16(data[offset+2 : offset+4])
	} else if (protocol == 1 || protocol == 58) && len(data) >= offset+8 {
		srcPort = binary.BigEndian.Uint16(data[offset+4 : offset+6])
		dstPort = binary.BigEndian.Uint16(data[offset+6 : offset+8])
	}
	return metadata.Destination.String() + ":" + itoa16(dstPort) + ">" + metadata.Source.String() + ":" + itoa16(srcPort) + "/" + string(rune(protocol)), nil
}

func sshTransportOffset(data []byte, version int) (int, uint8, error) {
	if version == 4 {
		return int(data[0]&0x0f) * 4, data[9], nil
	}
	next, offset := data[6], 40
	for count := 0; count < 8; count++ {
		switch next {
		case 0, 43, 60:
			if len(data) < offset+2 {
				return 0, 0, errors.New("truncated IPv6 extension header")
			}
			next, offset = data[offset], offset+(int(data[offset+1])+1)*8
		case 44:
			if len(data) < offset+8 {
				return 0, 0, errors.New("truncated IPv6 fragment header")
			}
			fragment := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			if fragment&0xfff8 != 0 {
				return 0, next, nil
			}
			next, offset = data[offset], offset+8
		case 51:
			if len(data) < offset+2 {
				return 0, 0, errors.New("truncated IPv6 authentication header")
			}
			next, offset = data[offset], offset+(int(data[offset+1])+2)*4
		default:
			return offset, next, nil
		}
		if len(data) < offset {
			return 0, 0, errors.New("invalid IPv6 extension length")
		}
	}
	return 0, 0, errors.New("too many IPv6 extension headers")
}

func itoa16(port uint16) string {
	var buf [5]byte
	i := len(buf)
	for port >= 10 {
		i--
		buf[i] = byte('0' + port%10)
		port /= 10
	}
	i--
	buf[i] = byte('0' + port)
	return string(buf[i:])
}

func (o *PacketOutbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		o.wg.Wait()
		return nil
	}
	o.closed = true
	if o.cancel != nil {
		o.cancel()
	}
	channel := o.conn
	o.conn = nil
	o.mu.Unlock()
	if channel != nil {
		_ = channel.Close()
	}
	o.wg.Wait()
	o.flowsMu.Lock()
	clear(o.flows)
	o.flowsMu.Unlock()
	o.logger.Info("SSH native packet tunnel stopped", "outbound_id", o.cfg.ID)
	return nil
}

var _ packet.Outbound = (*PacketOutbound)(nil)
