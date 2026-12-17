//go:build integration

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	proxy "vpn_client/inbound/proxy"
	tunin "vpn_client/inbound/tun"
	"vpn_client/outbound/openvpn"
	sshoutbound "vpn_client/outbound/ssh"
	"vpn_client/outbound/wireguard"
	"vpn_client/routing"
	"vpn_client/routing/packet"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	wireguardImage = "lscr.io/linuxserver/wireguard:latest"
	openvpnImage   = "kylemanna/openvpn:latest"
)

// These integration tests use real userspace VPN clients and Linux VPN server
// containers. The TUN inbound itself uses an in-memory device so tests never
// change the host's interfaces or routes.
func TestProxyInboundThroughOpenVPNOutbound(t *testing.T) {
	requireLinuxVPNContainers(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	echo := startTCPEchoTarget(t)
	server := startOpenVPNServer(t, ctx, int(echo.port))
	outbound := startOpenVPNOutbound(t, ctx, server)
	destination := net.JoinHostPort(resolveContainerHostGateway(t, ctx, server.container).String(), strconv.Itoa(echo.port))
	verifyProxyTraffic(t, ctx, outbound, destination)
}

func TestProxyInboundThroughWireGuardOutbound(t *testing.T) {
	requireLinuxVPNContainers(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	echo := startTCPEchoTarget(t)
	server := startWireGuardServer(t, ctx, int(echo.port))
	outbound := startWireGuardOutbound(t, ctx, server.profile)
	destination := net.JoinHostPort(resolveContainerHostGateway(t, ctx, server.container).String(), strconv.Itoa(echo.port))
	verifyProxyTraffic(t, ctx, outbound, destination)
}

func TestTunnelInboundThroughOpenVPNOutbound(t *testing.T) {
	requireLinuxVPNContainers(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	echo := startUDPEchoTarget(t)
	server := startOpenVPNServer(t, ctx, int(echo.port))
	outbound := startOpenVPNOutbound(t, ctx, server)
	verifyTunnelPacketTraffic(t, ctx, outbound, resolveContainerHostGateway(t, ctx, server.container), echo.port, netip.MustParseAddr("10.8.0.2"))
}

func TestTunnelInboundThroughWireGuardOutbound(t *testing.T) {
	requireLinuxVPNContainers(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	echo := startUDPEchoTarget(t)
	server := startWireGuardServer(t, ctx, int(echo.port))
	outbound := startWireGuardOutbound(t, ctx, server.profile)
	verifyTunnelPacketTraffic(t, ctx, outbound, resolveContainerHostGateway(t, ctx, server.container), echo.port, parseTunnelAddress(t, server.profile.address))
}

func TestTunnelInboundThroughSSHPacketOutbound(t *testing.T) {
	// This test reuses the SSH server fixture and exercises the native
	// tun@openssh.com packet path with a fake TUN device. It is intentionally
	// separate from the HTTP CONNECT SSH test because the server must permit
	// SSH tunnel forwarding and provide a configured remote TUN interface.
	requireLinuxVPNContainers(t)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	privateKey, publicKey := generateKeyPair(t)
	server := startSSHPacketServer(t, ctx, publicKey)
	pool := newPool(t, server, "private_key", privateKey, 1, time.Second, server.knownHosts)
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("start SSH pool for packet tunnel: %v", err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	packetOutbound, err := sshoutbound.NewPacketOutbound(sshoutbound.PacketConfig{ID: "e2e-ssh-packet", Unit: 0}, pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := packetOutbound.Start(ctx); err != nil {
		t.Fatalf("start SSH packet outbound: %v", err)
	}
	t.Cleanup(func() { _ = packetOutbound.Close() })
	containerExecOK(t, ctx, server.container, []string{"sh", "-c", "ip addr add 10.77.0.1 peer 10.77.0.2 dev tun0 && ip link set tun0 up"})
	containerExecOK(t, ctx, server.container, []string{"sh", "-c", "nohup socat UDP4-RECVFROM:5300,fork EXEC:/bin/cat >/tmp/socat.log 2>&1 </dev/null &"})
	verifyTunnelPacketTraffic(t, ctx, packetOutbound, netip.MustParseAddr("10.77.0.1"), 5300, netip.MustParseAddr("10.77.0.2"))
}

type vpnTCPEcho struct {
	port int
}

func startTCPEchoTarget(t *testing.T) vpnTCPEcho {
	t.Helper()
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	port := listener.Addr().(*net.TCPAddr).Port
	go serveEchoTarget(listener)
	return vpnTCPEcho{port: port}
}

type vpnUDPEcho struct {
	port uint16
}

func startUDPEchoTarget(t *testing.T) vpnUDPEcho {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], peer)
		}
	}()
	return vpnUDPEcho{port: port}
}

func resolveContainerHostGateway(t *testing.T, ctx context.Context, c testcontainers.Container) netip.Addr {
	t.Helper()
	output := containerOutput(t, ctx, c, []string{"sh", "-c", "getent hosts host.testcontainers.internal || nslookup host.testcontainers.internal"})
	for _, field := range strings.Fields(output) {
		if ip, err := netip.ParseAddr(field); err == nil && ip.Is4() {
			return ip
		}
	}
	t.Fatalf("could not resolve Docker host gateway in VPN container: %q", output)
	return netip.Addr{}
}

type wireGuardProfile struct {
	privateKey string
	publicKey  string
	endpoint   string
	address    string
}

type vpnContainer struct {
	container testcontainers.Container
	profile   wireGuardProfile
}

func startWireGuardServer(t *testing.T, ctx context.Context, hostPort int) *vpnContainer {
	t.Helper()
	c, err := testcontainers.Run(ctx, wireguardImage,
		testcontainers.WithExposedPorts("51820/udp"),
		testcontainers.WithEnv(map[string]string{
			"PUID": "1000", "PGID": "1000", "TZ": "Etc/UTC", "SERVERURL": "127.0.0.1",
			"SERVERPORT": "51820", "PEERS": "1", "PEERDNS": "auto", "INTERNAL_SUBNET": "10.13.13.0",
			"ALLOWEDIPS": "0.0.0.0/0", "LOG_CONFS": "false",
		}),
		testcontainers.WithHostPortAccess(hostPort),
		testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
			config.CapAdd = append(config.CapAdd, "NET_ADMIN")
			config.Devices = append(config.Devices, container.DeviceMapping{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"})
		}),
		testcontainers.WithWaitStrategy(wait.ForExec([]string{"wg", "show", "wg0"}).WithStartupTimeout(3*time.Minute)),
	)
	if err != nil {
		t.Fatalf("start WireGuard server container: %v", err)
	}
	cleanupVPNContainer(t, c)
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := c.MappedPort(ctx, "51820/udp")
	if err != nil {
		t.Fatal(err)
	}
	profileText := containerOutput(t, ctx, c, []string{"cat", "/config/peer1/peer1.conf"})
	values := parseWireGuardConfig(t, profileText)
	port, err := strconv.Atoi(mapped.Port())
	if err != nil {
		t.Fatal(err)
	}
	// WireGuard's UAPI accepts only an IP literal for endpoint, while
	// testcontainers may report the published host as "localhost".
	endpointIP := net.ParseIP(host)
	if endpointIP == nil {
		ips, lookupErr := net.LookupIP(host)
		if lookupErr != nil {
			t.Fatalf("resolve WireGuard published host %q: %v", host, lookupErr)
		}
		for _, ip := range ips {
			if ipv4 := ip.To4(); ipv4 != nil {
				endpointIP = ipv4
				break
			}
		}
		if endpointIP == nil && len(ips) > 0 {
			endpointIP = ips[0]
		}
	}
	if endpointIP == nil {
		t.Fatalf("resolve WireGuard published host %q: no IP addresses found", host)
	}
	values.endpoint = net.JoinHostPort(endpointIP.String(), strconv.Itoa(port))
	return &vpnContainer{container: c, profile: values}
}

func startSSHPacketServer(t *testing.T, ctx context.Context, publicKey string) *sshTestServer {
	t.Helper()
	c, err := testcontainers.Run(ctx, sshImage,
		testcontainers.WithExposedPorts("2222/tcp"),
		testcontainers.WithEnv(map[string]string{
			"PUID": "1000", "PGID": "1000", "TZ": "Etc/UTC", "USER_NAME": sshUser,
			"USER_PASSWORD": sshPassword, "PASSWORD_ACCESS": "true", "PUBLIC_KEY": publicKey,
			"DOCKER_MODS": "ghcr.io/linuxserver-playground/mods:openssh-server-ssh-tunnel",
		}),
		testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
			// sshd opens the TUN device for the authenticated channel. Run this
			// disposable fixture with the same device privileges a real tunnel
			// server needs, including NET_ADMIN for TUNSETIFF.
			config.Privileged = true
			config.CapAdd = append(config.CapAdd, "NET_ADMIN")
			config.Devices = append(config.Devices, container.DeviceMapping{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"})
		}),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("2222/tcp").WithStartupTimeout(2*time.Minute)),
	)
	if err != nil {
		t.Fatalf("start SSH packet server container: %v", err)
	}
	cleanupVPNContainer(t, c)
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := c.MappedPort(ctx, "2222/tcp")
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
	containerExecOK(t, ctx, c, []string{"sh", "-c", "apk add --no-cache iproute2 socat openssh && if grep -q '^PermitTunnel' /etc/ssh/sshd_config; then sed -i 's/^PermitTunnel.*/PermitTunnel point-to-point/' /etc/ssh/sshd_config; else echo 'PermitTunnel point-to-point' >> /etc/ssh/sshd_config; fi && chmod 0666 /dev/net/tun && ip tuntap add dev tun0 mode tun user vpn-e2e && /usr/sbin/sshd -t && pkill -HUP sshd && sleep 1 && /usr/sbin/sshd -T -C user=vpn-e2e,host=localhost,addr=127.0.0.1 | grep -q '^permittunnel point-to-point$'"})
	return &sshTestServer{container: c, host: host, port: port, knownHosts: knownHostsPath}
}

func parseWireGuardConfig(t *testing.T, text string) wireGuardProfile {
	t.Helper()
	section := ""
	profile := wireGuardProfile{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, value := strings.ToLower(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[1])
		switch section + "." + key {
		case "interface.privatekey":
			profile.privateKey = value
		case "interface.address":
			// The address is a CIDR prefix (usually /32); preserve it because
			// the WireGuard outbound validates and configures prefixes.
			profile.address = strings.TrimSpace(strings.Split(value, ",")[0])
			if profile.address != "" && !strings.Contains(profile.address, "/") {
				prefixLength := 128
				if address, err := netip.ParseAddr(profile.address); err == nil && address.Is4() {
					prefixLength = 32
				}
				profile.address += fmt.Sprintf("/%d", prefixLength)
			}
		case "peer.publickey":
			profile.publicKey = value
		case "peer.presharedkey":
			// LinuxServer may generate a preshared key, but the app accepts
			// peers without one as well.
		case "peer.endpoint":
			profile.endpoint = value
		}
	}
	if profile.privateKey == "" || profile.publicKey == "" || profile.address == "" {
		t.Fatalf("WireGuard peer config missing required fields: %q", text)
	}
	return profile
}

func TestParseWireGuardConfigPreservesOrDefaultsAddressPrefix(t *testing.T) {
	for _, test := range []struct {
		name, address, want string
	}{
		{name: "generated host address", address: "10.13.13.2", want: "10.13.13.2/32"},
		{name: "existing prefix", address: "10.13.13.2/24", want: "10.13.13.2/24"},
		{name: "first of multiple addresses", address: "10.13.13.2/32, fd00::2/128", want: "10.13.13.2/32"},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := parseWireGuardConfig(t, "[Interface]\nPrivateKey = a\nAddress = "+test.address+"\n[Peer]\nPublicKey = b\n")
			if profile.address != test.want {
				t.Fatalf("address = %q, want %q", profile.address, test.want)
			}
		})
	}
}

func startWireGuardOutbound(t *testing.T, ctx context.Context, profile wireGuardProfile) *wireguard.Outbound {
	t.Helper()
	privateKey, err := base64.StdEncoding.DecodeString(profile.privateKey)
	if err != nil || len(privateKey) != 32 {
		t.Fatalf("invalid WireGuard private key from peer config: %v", err)
	}
	publicKey, err := base64.StdEncoding.DecodeString(profile.publicKey)
	if err != nil || len(publicKey) != 32 {
		t.Fatalf("invalid WireGuard peer public key from peer config: %v", err)
	}
	outbound, err := wireguard.New(wireguard.Config{
		ID: "e2e-wireguard", PrivateKey: profile.privateKey, PeerPublicKey: profile.publicKey,
		Endpoint: profile.endpoint, Addresses: []string{profile.address}, AllowedIPs: []string{"0.0.0.0/0"},
		PersistentKeepalive: 5,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("configure WireGuard outbound: %v", err)
	}
	if err := outbound.Start(ctx); err != nil {
		t.Fatalf("start WireGuard outbound: %v", err)
	}
	t.Cleanup(func() { _ = outbound.Close() })
	return outbound
}

type openVPNProfile struct {
	text      string
	container testcontainers.Container
}

func startOpenVPNServer(t *testing.T, ctx context.Context, hostPort int) openVPNProfile {
	t.Helper()
	// Keep the server and its generated PKI in the same disposable container.
	// The process starts after the CA/client certificates are generated below.
	c, err := testcontainers.Run(ctx, openvpnImage,
		testcontainers.WithExposedPorts("1194/udp"),
		testcontainers.WithEntrypoint("sh", "-c"),
		testcontainers.WithCmd("sleep infinity"),
		testcontainers.WithHostPortAccess(hostPort),
		testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
			config.CapAdd = append(config.CapAdd, "NET_ADMIN")
			config.Devices = append(config.Devices, container.DeviceMapping{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"})
		}),
		testcontainers.WithWaitStrategy(wait.ForExec([]string{"sh", "-c", "command -v ovpn_genconfig && command -v ovpn_initpki"}).WithStartupTimeout(2*time.Minute)),
	)
	if err != nil {
		t.Fatalf("start OpenVPN setup container: %v", err)
	}
	cleanupVPNContainer(t, c)
	// Go requires a DNS SAN for TLS hostname verification; a legacy common
	// name alone is no longer sufficient. The image's EasyRSA wrapper does not
	// consistently propagate SAN options, so generate a disposable server cert
	// signed by the fixture CA with the SAN required by the client profile.
	containerExecOK(t, ctx, c, []string{"ovpn_genconfig", "-u", "udp://0.0.0.0:1194"})
	containerExecOK(t, ctx, c, []string{"sh", "-c", "EASYRSA_BATCH=1 EASYRSA_REQ_CN=localhost ovpn_initpki nopass"})
	containerExecOK(t, ctx, c, []string{"bash", "-c", "source /etc/openvpn/ovpn_env.sh && openssl req -new -newkey rsa:2048 -nodes -keyout \"$EASYRSA_PKI/private/$OVPN_CN.key\" -out /tmp/ovpn-server.csr -subj \"/CN=$OVPN_CN\" >/dev/null 2>&1 && printf 'basicConstraints=CA:FALSE\\nkeyUsage=digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:localhost\\n' >/tmp/ovpn-server.ext && openssl x509 -req -in /tmp/ovpn-server.csr -CA \"$EASYRSA_PKI/ca.crt\" -CAkey \"$EASYRSA_PKI/private/ca.key\" -CAcreateserial -out \"$EASYRSA_PKI/issued/$OVPN_CN.crt\" -days 3650 -sha256 -extfile /tmp/ovpn-server.ext >/dev/null 2>&1 && openssl x509 -in \"$EASYRSA_PKI/issued/$OVPN_CN.crt\" -noout -ext subjectAltName | grep -F 'DNS:localhost'"})
	containerExecOK(t, ctx, c, []string{"sh", "-c", "EASYRSA_BATCH=1 easyrsa build-client-full e2e nopass"})
	containerExecOK(t, ctx, c, []string{"sh", "-c", "nohup ovpn_run >/tmp/ovpn.log 2>&1 </dev/null &"})
	// A successful background-shell exit only proves that nohup was launched.
	// Wait for OpenVPN's own readiness marker so startup/configuration failures
	// surface with the daemon log instead of leaving the client's UDP handshake
	// blocked until the entire test suite times out.
	containerExecOK(t, ctx, c, []string{"sh", "-c", "for i in $(seq 1 90); do if grep -q 'Initialization Sequence Completed' /tmp/ovpn.log 2>/dev/null; then exit 0; fi; sleep 1; done; cat /tmp/ovpn.log >&2; exit 1"})
	port, err := c.MappedPort(ctx, "1194/udp")
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	profile := containerOutput(t, ctx, c, []string{"ovpn_getclient", "e2e"})
	profile = replaceOpenVPNRemote(profile, "0.0.0.0", host, port.Port())
	return openVPNProfile{text: profile, container: c}
}

func parseTunnelAddress(t *testing.T, raw string) netip.Addr {
	t.Helper()
	if address, err := netip.ParseAddr(raw); err == nil {
		return address
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("parse tunnel interface address %q: %v", raw, err)
	}
	return prefix.Addr()
}

func replaceOpenVPNRemote(profile, previousHost, host, port string) string {
	lines := strings.Split(profile, "\n")
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "remote" {
			transport := "udp"
			if len(fields) > 3 {
				transport = fields[3]
			}
			if fields[1] == previousHost || fields[1] == "127.0.0.1" || fields[1] == "localhost" {
				lines[i] = fmt.Sprintf("remote %s %s %s", host, port, transport)
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

func startOpenVPNOutbound(t *testing.T, ctx context.Context, server openVPNProfile) *openvpn.Outbound {
	t.Helper()
	outbound, err := openvpn.New(openvpn.Config{ID: "e2e-openvpn", ProfileText: server.text}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("configure OpenVPN outbound: %v", err)
	}
	// The OpenVPN control library can remain blocked in a reliable-layer read
	// when a UDP server silently drops the control exchange. Bound this E2E
	// setup independently of go test's global timeout and capture server logs
	// so a broken fixture reports its cause instead of hanging the whole job.
	startCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	startResult := make(chan error, 1)
	go func() { startResult <- outbound.Start(startCtx) }()
	select {
	case err := <-startResult:
		if err != nil {
			t.Fatalf("start OpenVPN outbound: %v; server log: %s", err, openVPNServerLog(t, ctx, server.container))
		}
	case <-startCtx.Done():
		serverLog := openVPNServerLog(t, ctx, server.container)
		_, _, _ = server.container.Exec(ctx, []string{"sh", "-c", "pkill -9 openvpn || true"})
		select {
		case err := <-startResult:
			t.Fatalf("start OpenVPN outbound timed out: %v; server log: %s", err, serverLog)
		case <-time.After(5 * time.Second):
			t.Fatalf("start OpenVPN outbound exceeded 75 seconds; server log: %s", serverLog)
		}
	}
	t.Cleanup(func() { _ = outbound.Close() })
	return outbound
}

func openVPNServerLog(t *testing.T, ctx context.Context, c testcontainers.Container) string {
	t.Helper()
	_, reader, err := c.Exec(ctx, []string{"sh", "-c", "cat /tmp/ovpn.log 2>/dev/null || true"})
	if err != nil {
		return "<could not read server log: " + err.Error() + ">"
	}
	output, err := io.ReadAll(reader)
	if err != nil {
		return "<could not read server log: " + err.Error() + ">"
	}
	return string(decodeExecOutput(output))
}

func verifyTunnelPacketTraffic(t *testing.T, ctx context.Context, outbound packet.Outbound, destination netip.Addr, destinationPort uint16, source netip.Addr) {
	t.Helper()
	if !destination.Is4() || !source.Is4() {
		t.Fatal("the current packet integration fixture requires IPv4")
	}
	echo := startTUNFakeDevice(t)
	inbound, err := tunin.NewWithDevice(tunin.Config{ID: "e2e-tun", MTU: 1400}, echo, func(context.Context, tunin.Config, string) (func() error, error) {
		return func() error { return nil }, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inbound.Close() })
	router, err := packet.NewRouter(packet.RouterConfig{Inbound: inbound, Outbounds: []packet.Outbound{outbound}, Selector: packet.FixedSelector{OutboundID: outbound.ID()}, Workers: 4, QueueSize: 32}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := router.Shutdown(shutdownCtx); err != nil {
			t.Errorf("stop packet router: %v", err)
		}
	})
	payload := payloadOfSize(16*1024+7, 0x6b)
	packetBytes := makeUDPv4Packet(t, source, destination, 43127, destinationPort, payload)
	echo.send(packetBytes)
	select {
	case response := <-echo.writes:
		got, err := udpPayload(response)
		if err != nil {
			t.Fatalf("decode returned TUN packet: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("TUN packet payload changed (got %d bytes, want %d)", len(got), len(payload))
		}
	case <-time.After(40 * time.Second):
		t.Fatal("timed out waiting for VPN packet response")
	}
}

func makeUDPv4Packet(t *testing.T, source, destination netip.Addr, sourcePort, destinationPort uint16, payload []byte) []byte {
	t.Helper()
	data := make([]byte, 20+8+len(payload))
	data[0] = 0x45
	binary.BigEndian.PutUint16(data[2:4], uint16(len(data)))
	binary.BigEndian.PutUint16(data[4:6], 0x72a1)
	data[8], data[9] = 64, 17
	src, dst := source.As4(), destination.As4()
	copy(data[12:16], src[:])
	copy(data[16:20], dst[:])
	binary.BigEndian.PutUint16(data[20:22], sourcePort)
	binary.BigEndian.PutUint16(data[22:24], destinationPort)
	binary.BigEndian.PutUint16(data[24:26], uint16(8+len(payload)))
	copy(data[28:], payload)
	binary.BigEndian.PutUint16(data[10:12], ipv4Checksum(data[:20]))
	return data
}

func ipv4Checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpPayload(data []byte) ([]byte, error) {
	metadata, err := packet.ParseMetadata(data)
	if err != nil {
		return nil, err
	}
	if metadata.Version != 4 || metadata.Protocol != 17 || len(data) < 28 {
		return nil, errors.New("response is not an IPv4 UDP packet")
	}
	offset := int(data[0]&0x0f) * 4
	payloadStart := offset + 8
	length := int(binary.BigEndian.Uint16(data[offset+4 : offset+6]))
	if length < 8 || payloadStart+length-8 > len(data) {
		return nil, errors.New("invalid UDP response length")
	}
	return data[payloadStart : payloadStart+length-8], nil
}

type tunnelFakeDevice struct {
	name   string
	reads  chan []byte
	writes chan []byte
	closed chan struct{}
	once   sync.Once
}

func startTUNFakeDevice(t *testing.T) *tunnelFakeDevice {
	t.Helper()
	device := &tunnelFakeDevice{name: "tun-e2e", reads: make(chan []byte, 16), writes: make(chan []byte, 16), closed: make(chan struct{})}
	t.Cleanup(func() { _ = device.Close() })
	return device
}

func (d *tunnelFakeDevice) Name() string { return d.name }
func (d *tunnelFakeDevice) Read(buffer []byte) (int, error) {
	select {
	case data := <-d.reads:
		return copy(buffer, data), nil
	case <-d.closed:
		return 0, io.EOF
	}
}
func (d *tunnelFakeDevice) Write(data []byte) (int, error) {
	copyData := append([]byte(nil), data...)
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	case d.writes <- copyData:
		return len(data), nil
	}
}
func (d *tunnelFakeDevice) Close() error { d.once.Do(func() { close(d.closed) }); return nil }
func (d *tunnelFakeDevice) send(data []byte) {
	d.reads <- append([]byte(nil), data...)
}

func verifyProxyTraffic(t *testing.T, ctx context.Context, outbound routing.StreamOutbound, destination string) {
	t.Helper()
	runtime := proxy.NewInboundRuntime(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := runtime.RegisterOutbound(outbound.ID(), outbound); err != nil {
		t.Fatal(err)
	}
	config := proxy.HTTPInboundConfig{ID: "e2e-proxy-" + outbound.ID(), Address: "127.0.0.1", Port: freeTCPPort(t), Route: outbound.ID()}
	status, err := runtime.Set(ctx, config, true)
	if err != nil {
		t.Fatalf("start HTTP proxy over %s: %v", outbound.ID(), err)
	}
	t.Cleanup(runtime.Close)
	for _, size := range []int{1, 64 * 1024, 2 * 1024 * 1024} {
		payload := payloadOfSize(size, byte(size))
		got := proxyRoundTrip(t, status.Address, destination, payload)
		if !bytes.Equal(got, payload) {
			t.Fatalf("%s proxy payload changed (got %d bytes, want %d)", outbound.ID(), len(got), len(payload))
		}
	}
	const clients = 8
	var wg sync.WaitGroup
	errCh := make(chan error, clients)
	for i := 0; i < clients; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := payloadOfSize(32*1024+i, byte(i+17))
			got, err := proxyRoundTripWithContext(ctx, status.Address, destination, payload)
			if err != nil {
				errCh <- err
			} else if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("parallel client %d payload mismatch", i)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func cleanupVPNContainer(t *testing.T, c testcontainers.Container) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := c.Terminate(ctx); err != nil {
			t.Errorf("terminate VPN server container: %v", err)
		}
	})
}

func containerExecOK(t *testing.T, ctx context.Context, c testcontainers.Container, command []string) string {
	t.Helper()
	exit, reader, err := c.Exec(ctx, command)
	if err != nil {
		t.Fatalf("container command %q: %v", command, err)
	}
	output, readErr := io.ReadAll(reader)
	if readErr != nil {
		t.Fatal(readErr)
	}
	output = decodeExecOutput(output)
	if exit != 0 {
		t.Fatalf("container command %q exited %d: %s", command, exit, output)
	}
	return string(output)
}

// Exec may return Docker's multiplexed stdout/stderr stream. Decode its
// 8-byte frame headers before treating command output as configuration text.
// If the reader is already demultiplexed, preserve it unchanged.
func decodeExecOutput(output []byte) []byte {
	var decoded bytes.Buffer
	for offset := 0; offset < len(output); {
		if len(output)-offset < 8 || (output[offset] != 1 && output[offset] != 2) ||
			output[offset+1] != 0 || output[offset+2] != 0 || output[offset+3] != 0 {
			return output
		}
		length := int(binary.BigEndian.Uint32(output[offset+4 : offset+8]))
		offset += 8
		if length < 0 || length > len(output)-offset {
			return output
		}
		_, _ = decoded.Write(output[offset : offset+length])
		offset += length
	}
	return decoded.Bytes()
}

func TestDecodeExecOutput(t *testing.T) {
	stdout := []byte("[Interface]\nAddress = 10.13.13.2\n")
	stderr := []byte("warning\n")
	framed := func(stream byte, content []byte) []byte {
		frame := make([]byte, 8+len(content))
		frame[0] = stream
		binary.BigEndian.PutUint32(frame[4:8], uint32(len(content)))
		copy(frame[8:], content)
		return frame
	}
	input := append(framed(1, stdout), framed(2, stderr)...)
	want := append(append([]byte{}, stdout...), stderr...)
	if got := decodeExecOutput(input); !bytes.Equal(got, want) {
		t.Fatalf("decode framed exec output = %q, want %q", got, want)
	}
	plain := []byte("already decoded")
	if got := decodeExecOutput(plain); !bytes.Equal(got, plain) {
		t.Fatalf("decode plain exec output = %q, want %q", got, plain)
	}
}

func containerOutput(t *testing.T, ctx context.Context, c testcontainers.Container, command []string) string {
	t.Helper()
	return containerExecOK(t, ctx, c, command)
}

func requireLinuxVPNContainers(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("VPN server containers require Linux /dev/net/tun; CI runs this suite on Linux")
	}
}
