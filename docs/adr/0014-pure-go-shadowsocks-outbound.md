# ADR 0014: Pure-Go Shadowsocks outbound

## Status

Accepted

## Decision

Add Shadowsocks as a selectable outbound that implements the existing stream outbound interface. Use the pure-Go `github.com/shadowsocks/go-shadowsocks2` AEAD stream implementation so the outbound does not require CGo, a helper executable, or a protocol-specific dynamic library.

The first implementation supports TCP stream routing with `chacha20-ietf-poly1305`, `aes-128-gcm`, and `aes-256-gcm`. For each routed connection it opens a context-aware TCP connection to the configured server, applies Shadowsocks AEAD framing, and sends the requested destination as the protocol address header. The remote Shadowsocks server resolves domain destinations. The outbound tracks open sockets and closes them during shutdown.

The server password is passed to the service only for the current run. The UI persists server address, port, cipher, and the fact that credentials are required; it never persists the password. UDP association, Shadowsocks 2022, and raw IP packet routing are outside this stream-only milestone.

## Consequences

- Shadowsocks servers can be selected by routes and used by HTTP CONNECT inbounds.
- Existing stream router interfaces remain unchanged.
- The application remains buildable with `CGO_ENABLED=0`; existing Wails platform integration remains as before.
- Packet-based TUN routing requires a separate packet-capable Shadowsocks implementation and is not implied by this outbound.
- See the upstream Apache-2.0 licensed Go implementation at `github.com/shadowsocks/go-shadowsocks2`.
