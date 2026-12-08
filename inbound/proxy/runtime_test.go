package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"vpn_client/routing"
	"vpn_client/routing/rules"
)

func TestInboundRuntimeUsesDefaultRouteForHTTPConnect(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetDone := make(chan struct{})
	go func() {
		defer close(targetDone)
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 4)
		if _, err := io.ReadFull(conn, buffer); err == nil {
			_, _ = conn.Write([]byte("pong"))
		}
	}()
	proxyPort, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	runtime := NewInboundRuntime(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer runtime.Close()
	status, err := runtime.Set(context.Background(), HTTPInboundConfig{ID: "in-1", Address: "127.0.0.1", Port: proxyPort, Route: "default-route"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Listening {
		t.Fatalf("listener status = %#v", status)
	}
	proxyConn, err := net.DialTimeout("tcp", status.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyConn.Close()
	targetHost, targetPortText, _ := net.SplitHostPort(target.Addr().String())
	targetPort, _ := strconv.Atoi(targetPortText)
	if _, err := io.WriteString(proxyConn, "CONNECT "+net.JoinHostPort(targetHost, strconv.Itoa(targetPort))+" HTTP/1.1\r\nHost: "+net.JoinHostPort(targetHost, strconv.Itoa(targetPort))+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = proxyConn.SetDeadline(time.Now().Add(2 * time.Second))
	response, err := http.ReadResponse(bufio.NewReader(proxyConn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %s", response.Status)
	}
	if _, err := proxyConn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	pong := make([]byte, 4)
	if _, err := io.ReadFull(proxyConn, pong); err != nil || string(pong) != "pong" {
		t.Fatalf("response payload = %q, %v", pong, err)
	}
	select {
	case <-targetDone:
	case <-time.After(2 * time.Second):
		t.Fatal("target did not receive connection")
	}
}

func TestInboundRuntimeStartsSSHRouteAndRejectsUntilOutboundIsRegistered(t *testing.T) {
	runtime := NewInboundRuntime(nil)
	defer runtime.Close()
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	status, err := runtime.Set(context.Background(), HTTPInboundConfig{ID: "in-1", Address: "127.0.0.1", Port: port, Route: "ssh-config"}, true)
	if err != nil {
		t.Fatalf("listener should start with a configured route ID: %v", err)
	}
	conn, err := net.DialTimeout("tcp", status.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("CONNECT status = %s", response.Status)
	}
}

type testRouteOutbound struct{ target string }

func (*testRouteOutbound) ID() string                  { return "filtered-outbound" }
func (*testRouteOutbound) Start(context.Context) error { return nil }
func (*testRouteOutbound) Close() error                { return nil }
func (o *testRouteOutbound) Dial(ctx context.Context, _ routing.DialRequest) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", o.target)
}

func TestInboundRuntimeRoutesOnlyMatchingDestinationFilters(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetDone := make(chan struct{})
	go func() {
		defer close(targetDone)
		connection, acceptErr := target.Accept()
		if acceptErr == nil {
			_, _ = io.Copy(io.Discard, connection)
			_ = connection.Close()
		}
	}()
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	runtime := NewInboundRuntime(nil)
	defer runtime.Close()
	if err := runtime.RegisterOutbound("filtered-outbound", &testRouteOutbound{target: target.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	config := HTTPInboundConfig{
		ID: "proxy-a", Address: "127.0.0.1", Port: port, Route: "default-route",
		Routes: []rules.Route{{ID: "google", InboundID: "proxy-a", OutboundID: "filtered-outbound", Priority: 10, Enabled: true, Filters: []rules.FilterSpec{{Type: rules.FilterDomain, Value: "google.com"}}}},
	}
	status, err := runtime.Set(context.Background(), config, true)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", status.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT mail.google.com:443 HTTP/1.1\r\nHost: mail.google.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %s", response.Status)
	}
	matched := false
	for _, snapshot := range runtime.Traffic() {
		if snapshot.Destination.Host == "mail.google.com" {
			if snapshot.OutboundID != "filtered-outbound" {
				t.Fatalf("selected outbound = %q, want filter route", snapshot.OutboundID)
			}
			matched = true
			break
		}
	}
	if !matched {
		t.Fatal("matching route traffic snapshot was not observed")
	}
	_ = conn.Close()
	select {
	case <-targetDone:
	case <-time.After(time.Second):
		t.Fatal("filtered outbound target did not close")
	}
}

func freePort() (uint16, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	return uint16(port), err
}
