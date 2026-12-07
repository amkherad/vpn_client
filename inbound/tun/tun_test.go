package tun

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type fakeDevice struct {
	mu     sync.Mutex
	reads  chan []byte
	writes chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{reads: make(chan []byte, 8), writes: make(chan []byte, 8), closed: make(chan struct{})}
}
func (f *fakeDevice) Name() string { return "tun-test" }
func (f *fakeDevice) Read(p []byte) (int, error) {
	select {
	case data := <-f.reads:
		return copy(p, data), nil
	case <-f.closed:
		return 0, io.EOF
	}
}
func (f *fakeDevice) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, errors.New("closed")
	default:
	}
	copyPacket := append([]byte(nil), p...)
	f.writes <- copyPacket
	return len(p), nil
}
func (f *fakeDevice) Close() error { f.once.Do(func() { close(f.closed) }); return nil }
func (f *fakeDevice) send(p []byte) {
	select {
	case <-f.closed:
		return
	default:
	}
	f.reads <- append([]byte(nil), p...)
}

func TestTunnelInboundReadsWritesAndCleansUp(t *testing.T) {
	device := newFakeDevice()
	configured := false
	cleaned := false
	in, err := NewWithDevice(Config{ID: "test", MTU: 1400, Addresses: []string{"10.0.0.1/24"}, Routes: []string{"0.0.0.0/0"}, ExcludedEndpoints: []string{"203.0.113.10"}}, device, func(_ context.Context, cfg Config, name string) (func() error, error) {
		configured = cfg.MTU == 1400 && name == "tun-test"
		return func() error { cleaned = true; return nil }, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	packets := make(chan []byte, 1)
	if err = in.Start(context.Background(), func(_ context.Context, p []byte) { packets <- p }); err != nil {
		t.Fatal(err)
	}
	if !configured {
		t.Fatal("interface was not configured")
	}
	data := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2}
	device.send(data)
	select {
	case got := <-packets:
		if len(got) != len(data) || got[0] != 0x45 {
			t.Fatalf("incorrect packet delivered: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TUN packet")
	}
	if err = in.WritePacket(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-device.writes:
		if len(got) != len(data) {
			t.Fatalf("write length = %d", len(got))
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for packet write")
	}
	if err = in.Close(); err != nil {
		t.Fatal(err)
	}
	if !cleaned {
		t.Fatal("interface cleanup was not called")
	}
	if err = in.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestTunnelContextCancellationClosesDevice(t *testing.T) {
	device := newFakeDevice()
	in, err := NewWithDevice(Config{ID: "cancel"}, device, func(context.Context, Config, string) (func() error, error) { return func() error { return nil }, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err = in.Start(ctx, func(context.Context, []byte) {}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-device.closed:
	case <-time.After(time.Second):
		t.Fatal("context cancellation did not close TUN device")
	}
}

func TestTunnelConfigurationValidation(t *testing.T) {
	device := newFakeDevice()
	_, err := NewWithDevice(Config{ID: "bad", MTU: 100}, device, func(context.Context, Config, string) (func() error, error) { return nil, nil }, nil)
	if err == nil {
		t.Fatal("accepted invalid MTU")
	}
	_, err = NewWithDevice(Config{ID: "bad", Addresses: []string{"not-a-prefix"}}, device, func(context.Context, Config, string) (func() error, error) { return nil, nil }, nil)
	if err == nil {
		t.Fatal("accepted invalid address")
	}
	_, err = NewWithDevice(Config{ID: "bad", Routes: []string{"::/0"}, ExcludedEndpoints: []string{"203.0.113.2"}}, newFakeDevice(), func(context.Context, Config, string) (func() error, error) { return nil, nil }, nil)
	if err == nil {
		t.Fatal("accepted an IPv6 default route without an IPv6 transport bypass")
	}
}
