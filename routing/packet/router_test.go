package packet

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeInbound struct {
	mu              sync.Mutex
	handler         Handler
	packets         chan []byte
	started, closed int
}

func (f *fakeInbound) ID() string { return "fake-tun" }
func (f *fakeInbound) Start(_ context.Context, h Handler) error {
	f.mu.Lock()
	f.handler = h
	f.started++
	f.mu.Unlock()
	return nil
}
func (f *fakeInbound) WritePacket(_ context.Context, p []byte) error {
	f.packets <- append([]byte(nil), p...)
	return nil
}
func (f *fakeInbound) Close() error { f.mu.Lock(); f.closed++; f.mu.Unlock(); return nil }
func (f *fakeInbound) send(p []byte) {
	f.mu.Lock()
	h := f.handler
	f.mu.Unlock()
	h(context.Background(), p)
}

type fakeOutbound struct {
	mu              sync.Mutex
	got             [][]byte
	started, closed int
}

func (f *fakeOutbound) ID() string { return "packet-out" }
func (f *fakeOutbound) Start(context.Context) error {
	f.mu.Lock()
	f.started++
	f.mu.Unlock()
	return nil
}
func (f *fakeOutbound) Close() error { f.mu.Lock(); f.closed++; f.mu.Unlock(); return nil }
func (f *fakeOutbound) ProcessPacket(_ context.Context, p []byte, write Writer) error {
	f.mu.Lock()
	f.got = append(f.got, append([]byte(nil), p...))
	f.mu.Unlock()
	reply := append([]byte(nil), p...)
	reply[8] = 63
	return write(context.Background(), reply)
}

func TestPacketRouterForwardsAndWritesResponse(t *testing.T) {
	in := &fakeInbound{packets: make(chan []byte, 2)}
	out := &fakeOutbound{}
	router, err := NewRouter(RouterConfig{Inbound: in, Outbounds: []Outbound{out}, Selector: FixedSelector{OutboundID: out.ID()}, Workers: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = router.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := ipv4Packet()
	in.send(p)
	select {
	case got := <-in.packets:
		if got[8] != 63 {
			t.Fatalf("response TTL = %d", got[8])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for outbound response")
	}
	if err = router.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if len(out.got) != 1 {
		t.Fatalf("outbound received %d packets", len(out.got))
	}
	if out.closed != 1 {
		t.Fatalf("outbound close count = %d", out.closed)
	}
}

func TestPacketRouterConcurrentPacketsAndCancellation(t *testing.T) {
	in := &fakeInbound{packets: make(chan []byte, 64)}
	out := &fakeOutbound{}
	router, err := NewRouter(RouterConfig{Inbound: in, Outbounds: []Outbound{out}, Selector: FixedSelector{OutboundID: out.ID()}, Workers: 4, QueueSize: 64}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err = router.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 32; n++ {
		in.send(ipv4Packet())
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		out.mu.Lock()
		count := len(out.got)
		out.mu.Unlock()
		if count == 32 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	out.mu.Lock()
	count := len(out.got)
	out.mu.Unlock()
	if count != 32 {
		t.Fatalf("processed %d of 32 packets", count)
	}
	cancel()
	shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err = router.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	in.mu.Lock()
	closed := in.closed
	in.mu.Unlock()
	if closed != 1 {
		t.Fatalf("inbound close count = %d", closed)
	}
}

func TestParseIPv4AndIPv6Metadata(t *testing.T) {
	v4, err := ParseMetadata(ipv4Packet())
	if err != nil {
		t.Fatal(err)
	}
	if v4.Version != 4 || v4.Protocol != 6 || v4.Source != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("unexpected IPv4 metadata: %+v", v4)
	}
	p := make([]byte, 40)
	p[0] = 0x60
	p[5] = 0
	p[6] = 17
	copy(p[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(p[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	v6, err := ParseMetadata(p)
	if err != nil {
		t.Fatal(err)
	}
	if v6.Version != 6 || v6.Protocol != 17 || v6.Destination != netip.MustParseAddr("2001:db8::2") {
		t.Fatalf("unexpected IPv6 metadata: %+v", v6)
	}
}

func TestParseMetadataRejectsMalformedPackets(t *testing.T) {
	for _, p := range [][]byte{nil, {0x40}, {0x45, 0, 0, 19}, {0x60}} {
		if _, err := ParseMetadata(p); err == nil {
			t.Fatalf("accepted malformed packet %x", p)
		}
	}
}

func ipv4Packet() []byte {
	return []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2}
}
