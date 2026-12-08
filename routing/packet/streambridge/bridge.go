// Package streambridge converts TCP packets from a packet router into ordinary
// TCP connections on a stream outbound. Other IP protocols are deliberately
// left to packet-capable outbounds such as OpenSSH tun@openssh.com.
package streambridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"vpn_client/routing"
	"vpn_client/routing/packet"
)

const defaultMTU = 1500

type Config struct {
	ID  string
	MTU int
}

// Bridge presents a StreamOutbound as a packet outbound with TCP flow
// translation. TCP is terminated in a gVisor userspace stack and relayed over
// StreamOutbound.Dial; response packets are emitted through the packet router's
// writer. UDP and other protocols return a clear unsupported-protocol error.
type Bridge struct {
	cfg     Config
	stream  routing.StreamOutbound
	logger  *slog.Logger
	opMu    sync.Mutex
	mu      sync.RWMutex
	started bool
	closed  bool
	ctx     context.Context
	cancel  context.CancelFunc
	stack   *stack.Stack
	link    *channel.Endpoint
	flowsMu sync.Mutex
	flows   map[string]flow
	wg      sync.WaitGroup
}

type flow struct {
	ctx     context.Context
	write   packet.Writer
	updated time.Time
}

func New(config Config, stream routing.StreamOutbound, logger *slog.Logger) (*Bridge, error) {
	if config.ID == "" || stream == nil {
		return nil, errors.New("stream bridge ID and stream outbound are required")
	}
	if config.MTU == 0 {
		config.MTU = defaultMTU
	}
	if config.MTU < 576 || config.MTU > 65535 {
		return nil, errors.New("stream bridge MTU must be between 576 and 65535")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Bridge{cfg: config, stream: stream, logger: logger.With("component", "packet_stream_bridge"), flows: make(map[string]flow)}, nil
}

func (b *Bridge) ID() string { return b.cfg.ID }

func (b *Bridge) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("stream bridge start context is required")
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("stream bridge is closed")
	}
	if b.started {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	if err := b.stream.Start(ctx); err != nil {
		return fmt.Errorf("start stream outbound %q for packet bridge: %w", b.stream.ID(), err)
	}
	link := channel.New(1024, uint32(b.cfg.MTU), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	if err := s.CreateNIC(1, link); err != nil {
		_ = b.stream.Close()
		return fmt.Errorf("create userspace TCP bridge NIC: %s", err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		s.Close()
		_ = b.stream.Close()
		return fmt.Errorf("enable packet bridge promiscuous mode: %s", err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		s.Close()
		_ = b.stream.Close()
		return fmt.Errorf("enable packet bridge source spoofing: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})
	forwarder := tcp.NewForwarder(s, 0, 4096, b.acceptTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	runCtx, cancel := context.WithCancel(ctx)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		cancel()
		s.Close()
		_ = b.stream.Close()
		return errors.New("stream bridge was closed during startup")
	}
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		cancel()
		s.Close()
		_ = b.stream.Close()
		return err
	}
	b.stack, b.link, b.ctx, b.cancel, b.started = s, link, runCtx, cancel, true
	b.wg.Add(1)
	b.mu.Unlock()
	go b.writeLoop(runCtx, link)
	b.logger.Info("packet TCP stream bridge started", "bridge_id", b.cfg.ID, "stream_outbound_id", b.stream.ID(), "mtu", b.cfg.MTU)
	return nil
}

func (b *Bridge) ProcessPacket(ctx context.Context, data []byte, write packet.Writer) error {
	if ctx == nil || write == nil {
		return errors.New("packet bridge context and response writer are required")
	}
	meta, err := packet.ParseMetadata(data)
	if err != nil {
		return err
	}
	offset, protocol, err := transportOffset(data, meta.Version)
	if err != nil {
		return err
	}
	if protocol != 6 {
		return fmt.Errorf("stream bridge supports TCP packets only; protocol %d requires a packet-capable outbound", protocol)
	}
	if len(data) < offset+20 {
		return errors.New("truncated TCP packet")
	}
	if tcpHeaderLength := int(data[offset+12]>>4) * 4; tcpHeaderLength < 20 || len(data) < offset+tcpHeaderLength {
		return errors.New("invalid TCP header length")
	}
	key := flowKey(data, true)
	b.flowsMu.Lock()
	if len(b.flows) >= 16384 {
		for key, f := range b.flows {
			if f.ctx.Err() != nil || time.Since(f.updated) > 2*time.Minute {
				delete(b.flows, key)
			}
		}
	}
	b.flows[key] = flow{ctx: ctx, write: write, updated: time.Now()}
	b.flowsMu.Unlock()
	b.mu.RLock()
	link, started, closed := b.link, b.started, b.closed
	b.mu.RUnlock()
	if !started || closed || link == nil {
		return errors.New("packet TCP stream bridge is not running")
	}
	linkProtocol := ipv6.ProtocolNumber
	if meta.Version == 4 {
		linkProtocol = ipv4.ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	link.InjectInbound(linkProtocol, pkt)
	pkt.DecRef()
	return nil
}

func (b *Bridge) acceptTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	queue := &waiter.Queue{}
	endpoint, tcpErr := req.CreateEndpoint(queue)
	req.Complete(tcpErr != nil)
	if tcpErr != nil {
		b.logger.Debug("reject TCP flow in packet bridge", "error", tcpErr)
		return
	}
	conn := gonet.NewTCPConn(queue, endpoint)
	go b.relayTCP(conn, id)
}

func (b *Bridge) relayTCP(local net.Conn, id stack.TransportEndpointID) {
	defer local.Close()
	destination, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return
	}
	ctx, cancel := context.WithCancel(b.ctx)
	defer cancel()
	remote, err := b.stream.Dial(ctx, routing.DialRequest{Destination: routing.Destination{Network: "tcp", Host: destination.String(), Port: id.LocalPort}})
	if err != nil {
		b.logger.Debug("dial TCP packet flow through stream outbound failed", "destination", net.JoinHostPort(destination.String(), strconv.Itoa(int(id.LocalPort))), "error", err)
		return
	}
	defer remote.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, local); closeWrite(remote); done <- struct{}{} }()
	go func() { _, _ = io.Copy(local, remote); closeWrite(local); done <- struct{}{} }()
	<-done
	_ = local.Close()
	_ = remote.Close()
	<-done
}

func closeWrite(conn net.Conn) {
	if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closeWriter.CloseWrite()
	}
}

func (b *Bridge) writeLoop(ctx context.Context, link *channel.Endpoint) {
	defer b.wg.Done()
	for {
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			return
		}
		data := append([]byte(nil), pkt.ToView().AsSlice()...)
		pkt.DecRef()
		key := flowKey(data, false)
		b.flowsMu.Lock()
		f, ok := b.flows[key]
		if ok && (f.ctx.Err() != nil || time.Since(f.updated) > 2*time.Minute) {
			delete(b.flows, key)
			ok = false
		}
		b.flowsMu.Unlock()
		if ok {
			if err := f.write(ctx, data); err != nil && ctx.Err() == nil {
				b.logger.Debug("write bridged TCP packet to TUN inbound failed", "error", err)
			}
		}
	}
}

func flowKey(data []byte, reverse bool) string {
	meta, err := packet.ParseMetadata(data)
	if err != nil {
		return ""
	}
	offset, protocol, err := transportOffset(data, meta.Version)
	if err != nil || protocol != 6 || len(data) < offset+4 {
		return ""
	}
	srcPort, dstPort := binary.BigEndian.Uint16(data[offset:offset+2]), binary.BigEndian.Uint16(data[offset+2:offset+4])
	if reverse {
		meta.Source, meta.Destination = meta.Destination, meta.Source
		srcPort, dstPort = dstPort, srcPort
	}
	return meta.Source.String() + ":" + strconv.Itoa(int(srcPort)) + ">" + meta.Destination.String() + ":" + strconv.Itoa(int(dstPort)) + "/tcp"
}

func transportOffset(data []byte, version int) (int, uint8, error) {
	if version == 4 {
		if len(data) < 20 {
			return 0, 0, errors.New("truncated IPv4 packet")
		}
		offset := int(data[0]&0x0f) * 4
		if offset < 20 || len(data) < offset {
			return 0, 0, errors.New("invalid IPv4 header length")
		}
		fragment := binary.BigEndian.Uint16(data[6:8])
		if fragment&0x1fff != 0 {
			return 0, 0, errors.New("non-initial IPv4 fragments cannot be bridged to a TCP stream")
		}
		return offset, data[9], nil
	}
	if version != 6 || len(data) < 40 {
		return 0, 0, errors.New("invalid IPv6 packet")
	}
	next, offset := data[6], 40
	for hops := 0; hops < 8; hops++ {
		switch next {
		case 0, 43, 60: // Hop-by-hop, routing, destination options.
			if len(data) < offset+2 {
				return 0, 0, errors.New("truncated IPv6 extension header")
			}
			next, offset = data[offset], offset+(int(data[offset+1])+1)*8
		case 44: // Fragment header.
			if len(data) < offset+8 {
				return 0, 0, errors.New("truncated IPv6 fragment header")
			}
			fragment := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			if fragment&0xfff8 != 0 {
				return 0, 0, errors.New("non-initial IPv6 fragments cannot be bridged to a TCP stream")
			}
			next, offset = data[offset], offset+8
		case 51: // Authentication header.
			if len(data) < offset+2 {
				return 0, 0, errors.New("truncated IPv6 authentication header")
			}
			next, offset = data[offset], offset+(int(data[offset+1])+2)*4
		default:
			if len(data) < offset {
				return 0, 0, errors.New("invalid IPv6 extension length")
			}
			return offset, next, nil
		}
		if len(data) < offset {
			return 0, 0, errors.New("invalid IPv6 extension length")
		}
	}
	return 0, 0, errors.New("too many IPv6 extension headers")
}

func (b *Bridge) Close() error {
	b.opMu.Lock()
	defer b.opMu.Unlock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.wg.Wait()
		return nil
	}
	b.closed = true
	if b.cancel != nil {
		b.cancel()
	}
	s, started := b.stack, b.started
	b.mu.Unlock()
	if s != nil {
		s.Close()
	}
	if started {
		b.wg.Wait()
	}
	streamErr := b.stream.Close()
	b.flowsMu.Lock()
	clear(b.flows)
	b.flowsMu.Unlock()
	b.logger.Info("packet TCP stream bridge stopped", "bridge_id", b.cfg.ID)
	return streamErr
}

var _ packet.Outbound = (*Bridge)(nil)
