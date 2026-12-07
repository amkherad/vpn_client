package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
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

func TestInboundRuntimeRejectsUnavailableSSHRoute(t *testing.T) {
	runtime := NewInboundRuntime(nil)
	defer runtime.Close()
	_, err := runtime.Set(context.Background(), HTTPInboundConfig{ID: "in-1", Address: "127.0.0.1", Port: 8080, Route: "ssh-config"}, true)
	if err == nil || !strings.Contains(err.Error(), "DefaultRoute") {
		t.Fatalf("error = %v", err)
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
