package httpconnect

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"vpn_client/routing"
)

func TestConnectWaitsForAcceptAndPreservesBufferedTunnelData(t *testing.T) {
	proxy := New("test", "127.0.0.1:0")
	connections := make(chan routing.InboundConnection, 1)
	if err := proxy.Start(context.Background(), func(_ context.Context, conn routing.InboundConnection) { connections <- conn }); err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	client, err := net.Dial("tcp", proxy.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nhello"); err != nil {
		t.Fatal(err)
	}
	conn := <-connections
	if got := conn.Destination(); got.Network != "tcp" || got.Host != "example.com" || got.Port != 443 {
		t.Fatalf("destination = %#v", got)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := bufio.NewReader(client).Peek(1); err == nil {
		t.Fatal("proxy responded before the router accepted the tunnel")
	}
	_ = client.SetReadDeadline(time.Time{})
	if err := conn.Accept(context.Background()); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %s", response.Status)
	}
	_ = client.SetReadDeadline(time.Time{})
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("buffered tunnel data = %q, %v", got, err)
	}
}

func TestRejectWritesProxyStatus(t *testing.T) {
	for _, test := range []struct{ code, want string }{{routing.RejectDialFailed, "502 Bad Gateway"}, {routing.RejectOverloaded, "503 Service Unavailable"}, {routing.RejectInvalidDestination, "400 Bad Request"}} {
		t.Run(test.code, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			conn := &connection{Conn: server}
			result := make(chan string, 1)
			go func() { line, _ := bufio.NewReader(client).ReadString('\n'); result <- line }()
			if err := conn.Reject(context.Background(), routing.Rejection{Code: test.code}); err != nil {
				t.Fatal(err)
			}
			got := <-result
			if !strings.HasPrefix(got, "HTTP/1.1 "+test.want) {
				t.Fatalf("response = %q", got)
			}
		})
	}
}

func TestPlainHTTPProxyRequestIsForwardedInOriginForm(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	result := make(chan *connection, 1)
	resultErr := make(chan error, 1)
	go func() {
		conn, err := newConnection(server, time.Now())
		if err != nil {
			resultErr <- err
			return
		}
		result <- conn
	}()
	if _, err := io.WriteString(client, "GET http://example.com:51821/status?full=1 HTTP/1.1\r\nHost: example.com:51821\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	var conn *connection
	select {
	case conn = <-result:
	case err := <-resultErr:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("timed out creating HTTP proxy connection")
	}
	defer conn.Close()
	if destination := conn.Destination(); destination.Host != "example.com" || destination.Port != 51821 {
		t.Fatalf("destination = %#v", destination)
	}
	forwarded, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		t.Fatal(err)
	}
	if forwarded.RequestURI != "/status?full=1" {
		t.Fatalf("forwarded request URI = %q", forwarded.RequestURI)
	}
	if forwarded.Host != "example.com:51821" {
		t.Fatalf("forwarded Host = %q", forwarded.Host)
	}
	if forwarded.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("proxy credentials were forwarded to the origin")
	}
}
