//go:build integration

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	proxy "vpn_client/inbound/proxy"
	sshoutbound "vpn_client/outbound/ssh"
)

const (
	sshImage       = "lscr.io/linuxserver/openssh-server:latest"
	sshUser        = "vpn-e2e"
	sshPassword    = "e2e-only-password"
	sshOutboundID  = "e2e-ssh"
	proxyInboundID = "e2e-proxy"
)

// These tests exercise the actual HTTP CONNECT listener, router, SSH pool and
// SSH server. Run with: go test -tags=integration ./tests/e2e -count=1.
func TestSSHOutboundThroughHTTPProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	privateKey, publicKey := generateKeyPair(t)
	server := startSSHServer(t, ctx, publicKey)

	for _, scenario := range []struct {
		name         string
		authMethod   string
		poolSize     int
		healthPeriod time.Duration
	}{
		{name: "password_single_connection", authMethod: "password", poolSize: 1, healthPeriod: 500 * time.Millisecond},
		{name: "private_key_three_connections", authMethod: "private_key", poolSize: 3, healthPeriod: time.Second},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			endpoint := startProxyPath(t, server, scenario.authMethod, privateKey, scenario.poolSize, scenario.healthPeriod)

			for _, size := range []int{1, 32 * 1024, 2 * 1024 * 1024} {
				t.Run(fmt.Sprintf("payload_%d_bytes", size), func(t *testing.T) {
					payload := payloadOfSize(size, byte(size))
					got := proxyRoundTrip(t, endpoint, server.targetAddress(), payload)
					if !bytes.Equal(got, payload) {
						t.Fatalf("echo payload differs (got %d bytes, want %d)", len(got), len(payload))
					}
				})
			}

			t.Run("parallel_clients_keep_payloads_isolated", func(t *testing.T) {
				const clients = 16
				errCh := make(chan error, clients)
				var wg sync.WaitGroup
				for index := 0; index < clients; index++ {
					index := index
					wg.Add(1)
					go func() {
						defer wg.Done()
						payload := payloadOfSize(96*1024+index, byte(index+1))
						got, err := proxyRoundTripWithContext(t.Context(), endpoint, server.targetAddress(), payload)
						if err != nil {
							errCh <- err
							return
						}
						if !bytes.Equal(got, payload) {
							errCh <- fmt.Errorf("client %d payload corruption: got %d bytes, want %d", index, len(got), len(payload))
						}
					}()
				}
				wg.Wait()
				close(errCh)
				for err := range errCh {
					t.Error(err)
				}
			})

			t.Run("inbound_shutdown_and_session_cleanup", func(t *testing.T) {
				connection, err := net.DialTimeout("tcp", endpoint, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if err := sendConnect(connection, server.targetAddress()); err != nil {
					_ = connection.Close()
					t.Fatal(err)
				}
				_ = connection.Close()
				waitForNoActiveSSHChannels(t, server.pool)
				stopCtx, stopCancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer stopCancel()
				status, err := server.runtime.Set(stopCtx, server.config, false)
				if err != nil {
					t.Fatalf("stop HTTP proxy inbound: %v", err)
				}
				if status.Listening {
					t.Fatalf("inbound still reports listening after stop: %#v", status)
				}
			})
		})
	}
}

func TestSSHOutboundRejectsInvalidAuthenticationAndHostKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	_, publicKey := generateKeyPair(t)
	server := startSSHServer(t, ctx, publicKey)

	t.Run("wrong_password", func(t *testing.T) {
		pool := newPool(t, server, "password", "incorrect-password", 1, time.Second, server.knownHosts)
		err := pool.Start(ctx)
		_ = pool.Close()
		if err == nil {
			t.Fatal("expected SSH authentication to fail")
		}
	})

	t.Run("unknown_server_host_key", func(t *testing.T) {
		_, wrongKeyText := generateKeyPair(t)
		wrongKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(wrongKeyText))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "known_hosts")
		line := knownhosts.Line([]string{net.JoinHostPort(server.host, strconv.Itoa(int(server.port)))}, wrongKey)
		if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pool := newPool(t, server, "password", sshPassword, 1, time.Second, path)
		err = pool.Start(ctx)
		_ = pool.Close()
		if err == nil {
			t.Fatal("expected SSH host key verification to fail")
		}
	})
}

type sshTestServer struct {
	container  *testcontainers.DockerContainer
	host       string
	port       uint16
	target     net.Listener
	targetPort int
	knownHosts string
	runtime    *proxy.InboundRuntime
	pool       *sshoutbound.Pool
	config     proxy.HTTPInboundConfig
}

func startSSHServer(t *testing.T, ctx context.Context, publicKey string) *sshTestServer {
	t.Helper()
	target, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	targetPort := target.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = target.Close() })
	go serveEchoTarget(target)

	container, err := testcontainers.Run(ctx, sshImage,
		testcontainers.WithExposedPorts("2222/tcp"),
		testcontainers.WithEnv(map[string]string{
			"PUID": "1000", "PGID": "1000", "TZ": "Etc/UTC",
			"USER_NAME": sshUser, "USER_PASSWORD": sshPassword,
			"PASSWORD_ACCESS": "true", "PUBLIC_KEY": publicKey,
			"DOCKER_MODS": "ghcr.io/linuxserver-playground/mods:openssh-server-ssh-tunnel",
		}),
		testcontainers.WithHostPortAccess(targetPort),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("2222/tcp").WithStartupTimeout(2*time.Minute)),
	)
	if err != nil {
		t.Fatalf("start SSH test container: %v", err)
	}
	t.Cleanup(func() {
		terminateCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := container.Terminate(terminateCtx); err != nil {
			t.Errorf("terminate SSH test container: %v", err)
		}
	})

	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := container.MappedPort(ctx, "2222/tcp")
	if err != nil {
		t.Fatal(err)
	}
	portValue, err := strconv.Atoi(mapped.Port())
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(portValue)
	serverKey := readSSHHostKey(t, ctx, host, port)
	knownHostsPath := filepath.Join(t.TempDir(), "known_hosts")
	knownHostsLine := knownhosts.Line([]string{net.JoinHostPort(host, strconv.Itoa(portValue))}, serverKey)
	if err := os.WriteFile(knownHostsPath, []byte(knownHostsLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return &sshTestServer{container: container, host: host, port: port, target: target, targetPort: targetPort, knownHosts: knownHostsPath}
}

func (s *sshTestServer) targetAddress() string {
	return net.JoinHostPort(testcontainers.HostInternal, strconv.Itoa(s.targetPort))
}

func startProxyPath(t *testing.T, server *sshTestServer, authMethod, privateKey string, poolSize int, healthInterval time.Duration) string {
	t.Helper()
	credential := sshPassword
	if authMethod == "private_key" {
		credential = privateKey
	}
	pool := newPool(t, server, authMethod, credential, poolSize, healthInterval, server.knownHosts)
	ctx := t.Context()
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("start SSH outbound pool (%s, %d connections): %v", authMethod, poolSize, err)
	}
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Errorf("close SSH outbound pool: %v", err)
		}
	})

	runtime := proxy.NewInboundRuntime(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := runtime.RegisterOutbound(sshOutboundID, pool); err != nil {
		t.Fatal(err)
	}
	config := proxy.HTTPInboundConfig{ID: proxyInboundID, Address: "127.0.0.1", Port: freeTCPPort(t), Route: sshOutboundID}
	status, err := runtime.Set(ctx, config, true)
	if err != nil {
		t.Fatalf("start HTTP CONNECT inbound: %v", err)
	}
	if !status.Listening {
		t.Fatalf("HTTP inbound did not become ready: %#v", status)
	}
	t.Cleanup(runtime.Close)
	server.pool, server.runtime, server.config = pool, runtime, config
	return status.Address
}

func newPool(t *testing.T, server *sshTestServer, authMethod, credential string, poolSize int, healthInterval time.Duration, knownHosts string) *sshoutbound.Pool {
	t.Helper()
	password, key := "", ""
	if authMethod == "password" {
		password = credential
	} else {
		key = credential
	}
	pool, err := sshoutbound.New(sshoutbound.Config{
		ID: sshOutboundID, Host: server.host, Port: server.port, Username: sshUser,
		AuthMethod: authMethod, Password: password, PrivateKey: key,
		ConcurrentConnections: poolSize, HealthCheckInterval: healthInterval,
		ConnectTimeout: 8 * time.Second, KnownHostsFile: knownHosts,
	})
	if err != nil {
		t.Fatalf("configure SSH outbound: %v", err)
	}
	return pool
}

func readSSHHostKey(t *testing.T, ctx context.Context, host string, port uint16) ssh.PublicKey {
	t.Helper()
	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatalf("connect to SSH server to capture host key: %v", err)
	}
	defer connection.Close()
	var serverKey ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(connection, address, &ssh.ClientConfig{
		User: sshUser,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			serverKey = key
			return nil
		},
		Timeout: 5 * time.Second,
	})
	if serverKey == nil {
		t.Fatalf("SSH handshake did not present a host key: %v", err)
	}
	return serverKey
}

func generateKeyPair(t *testing.T) (privateKey string, publicKey string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "vpn-client-e2e")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), string(ssh.MarshalAuthorizedKey(mustSignerPublicKey(t, key)))
}

func mustSignerPublicKey(t *testing.T, key ed25519.PrivateKey) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

func serveEchoTarget(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func(connection net.Conn) {
			defer connection.Close()
			buffer := make([]byte, 32*1024)
			for {
				n, readErr := connection.Read(buffer)
				if n > 0 {
					if _, writeErr := connection.Write(buffer[:n]); writeErr != nil {
						return
					}
				}
				if readErr != nil {
					break
				}
			}
			if closeWriter, ok := connection.(interface{ CloseWrite() error }); ok {
				_ = closeWriter.CloseWrite()
			}
		}(connection)
	}
}

func proxyRoundTrip(t *testing.T, proxyAddress, target string, payload []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	result, err := proxyRoundTripWithContext(ctx, proxyAddress, target, payload)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func proxyRoundTripWithContext(ctx context.Context, proxyAddress, target string, payload []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("dial HTTP proxy: %w", err)
	}
	defer connection.Close()
	deadline, ok := ctx.Deadline()
	if ok {
		_ = connection.SetDeadline(deadline)
	}
	reader := bufio.NewReader(connection)
	if err := writeConnect(connection, target); err != nil {
		return nil, err
	}
	request := &http.Request{Method: http.MethodConnect}
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, fmt.Errorf("CONNECT returned %s", response.Status)
	}
	writeResult := make(chan error, 1)
	go func() {
		_, writeErr := io.Copy(connection, bytes.NewReader(payload))
		writeResult <- writeErr
	}()

	got := make([]byte, len(payload))
	_, err = io.ReadFull(reader, got)
	if err != nil {
		return nil, fmt.Errorf("read echoed payload (%d bytes expected): %w", len(payload), err)
	}
	if err := <-writeResult; err != nil {
		return nil, fmt.Errorf("write payload: %w", err)
	}
	return got, nil
}

func sendConnect(connection net.Conn, target string) error {
	reader := bufio.NewReader(connection)
	if err := writeConnect(connection, target); err != nil {
		return err
	}
	_ = connection.SetReadDeadline(time.Now().Add(20 * time.Second))
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		return fmt.Errorf("CONNECT returned %s", response.Status)
	}
	return nil
}

func writeConnect(connection net.Conn, target string) error {
	if _, err := fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return fmt.Errorf("send CONNECT request: %w", err)
	}
	return nil
}

func payloadOfSize(size int, seed byte) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*31) ^ seed
	}
	return payload
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	return uint16(port)
}

func waitForNoActiveSSHChannels(t *testing.T, pool *sshoutbound.Pool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		active := 0
		for _, slot := range pool.Status().Slots {
			active += slot.Active
		}
		if active == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("SSH channel remained active after client disconnected: %#v", pool.Status().Slots)
}
