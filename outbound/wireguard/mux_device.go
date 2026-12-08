package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"vpn_client/routing/packet"
)

const packetIngressQueue = 512

type flowWriter struct {
	ctx     context.Context
	write   packet.Writer
	updated time.Time
}

// muxDevice lets the same userspace WireGuard device serve TCP dials through
// netstack and raw packets from the packet router.
type muxDevice struct {
	base        wgtun.Device
	packets     chan []byte
	injected    chan []byte
	done        chan struct{}
	closeOnce   sync.Once
	writerMu    sync.Mutex
	flowWriters map[string]flowWriter
}

func newMuxDevice(base wgtun.Device) *muxDevice {
	m := &muxDevice{base: base, packets: make(chan []byte, packetIngressQueue), injected: make(chan []byte, packetIngressQueue), done: make(chan struct{}), flowWriters: make(map[string]flowWriter)}
	go m.readNetstack()
	return m
}

func (m *muxDevice) readNetstack() {
	batchSize := m.base.BatchSize()
	if batchSize < 1 {
		batchSize = 1
	}
	bufs := make([][]byte, batchSize)
	for index := range bufs {
		bufs[index] = make([]byte, 65535)
	}
	sizes := make([]int, batchSize)
	for {
		n, err := m.base.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for index := 0; index < n; index++ {
			copyOfPacket := append([]byte(nil), bufs[index][:sizes[index]]...)
			select {
			case m.packets <- copyOfPacket:
			case <-m.done:
				return
			}
		}
	}
}

func (m *muxDevice) File() *os.File { return m.base.File() }

func (m *muxDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset >= len(bufs[0]) {
		return 0, errors.New("invalid WireGuard TUN read buffers")
	}
	select {
	case <-m.done:
		return 0, net.ErrClosed
	case data := <-m.injected:
		return copyPacketToBuffer(bufs, sizes, offset, data)
	case data := <-m.packets:
		return copyPacketToBuffer(bufs, sizes, offset, data)
	}
}

func copyPacketToBuffer(bufs [][]byte, sizes []int, offset int, data []byte) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset > len(bufs[0]) || len(data) > len(bufs[0])-offset {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(bufs[0][offset:], data)
	if sizes[0] != len(data) {
		return 0, io.ErrShortWrite
	}
	return 1, nil
}

func (m *muxDevice) Write(bufs [][]byte, offset int) (int, error) {
	n, err := m.base.Write(bufs, offset)
	for index := 0; index < n; index++ {
		start := offset
		if start < 0 || start > len(bufs[index]) {
			return index, errors.New("invalid WireGuard TUN write offset")
		}
		data := bufs[index][start:]
		forwardKey, _, keyErr := packetFlowKeys(data)
		if keyErr != nil || forwardKey == "" {
			continue
		}
		m.writerMu.Lock()
		flow := m.flowWriters[forwardKey]
		if time.Since(flow.updated) > 2*time.Minute {
			delete(m.flowWriters, forwardKey)
			flow = flowWriter{}
		}
		m.writerMu.Unlock()
		if flow.write != nil && flow.ctx.Err() == nil {
			_ = flow.write(flow.ctx, data)
		}
	}
	return n, err
}

func (m *muxDevice) MTU() (int, error)          { return m.base.MTU() }
func (m *muxDevice) Name() (string, error)      { return m.base.Name() }
func (m *muxDevice) Events() <-chan wgtun.Event { return m.base.Events() }
func (m *muxDevice) BatchSize() int             { return m.base.BatchSize() }

func (m *muxDevice) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.done)
		err = m.base.Close()
	})
	return err
}

func (m *muxDevice) processPacket(ctx context.Context, data []byte, write packet.Writer) error {
	if ctx == nil || write == nil {
		return errors.New("WireGuard packet context and response writer are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := packet.ParseMetadata(data); err != nil {
		return err
	}
	_, reverseKey, err := packetFlowKeys(data)
	if err != nil {
		return err
	}
	if reverseKey != "" {
		m.writerMu.Lock()
		m.flowWriters[reverseKey] = flowWriter{ctx: ctx, write: write, updated: time.Now()}
		m.writerMu.Unlock()
	}
	copyOfPacket := append([]byte(nil), data...)
	select {
	case m.injected <- copyOfPacket:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-m.done:
		return net.ErrClosed
	default:
		return errors.New("WireGuard packet input queue is full")
	}
}

func packetFlowKeys(data []byte) (string, string, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return "", "", err
	}
	protocol := metadata.Protocol
	offset := 0
	sourcePort, destinationPort := uint16(0), uint16(0)
	if metadata.Version == 4 {
		offset = int(data[0]&0x0f) * 4
	} else {
		offset = 40
	}
	if (protocol == 6 || protocol == 17) && len(data) >= offset+4 {
		sourcePort = uint16(data[offset])<<8 | uint16(data[offset+1])
		destinationPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
	}
	forward := packetFlowKey(metadata.Source, metadata.Destination, protocol, sourcePort, destinationPort)
	reverse := packetFlowKey(metadata.Destination, metadata.Source, protocol, destinationPort, sourcePort)
	return forward, reverse, nil
}

func packetFlowKey(source, destination netip.Addr, protocol uint8, sourcePort, destinationPort uint16) string {
	return source.String() + "/" + destination.String() + "/" + strconv.Itoa(int(protocol)) + "/" + strconv.Itoa(int(sourcePort)) + "/" + strconv.Itoa(int(destinationPort))
}

var _ wgtun.Device = (*muxDevice)(nil)
