# ADR 0016: In-process Xray VLESS/REALITY outbound

## Status

Accepted

## Decision

Add Xray VLESS with REALITY as a selectable stream outbound by embedding the relevant `github.com/xtls/xray-core` client packages in the application. Use Xray's dispatcher and VLESS implementation so VLESS framing, REALITY handshakes, and XTLS Vision flow are handled by the protocol implementation instead of being recreated in the application. Start only the dispatcher, proxyman managers, TCP transport, REALITY security, and VLESS outbound components needed by this feature.

Users configure the server address and port, REALITY server name, X25519 public key, optional short ID and SpiderX path, TLS fingerprint, VLESS flow, and user UUID. The UUID is passed to the service when connecting and held in memory; it is never stored in the saved outbound configuration. The supported flow settings are no flow and `xtls-rprx-vision`. The implementation routes TCP streams through the Xray client and does not claim packet routing support.

## Consequences

- VLESS/REALITY sessions use the same `routing.StreamOutbound` contract as the other stream transports, with no router changes.
- Xray Core and its transitive protocol code are compiled into the application. The feature introduces no helper process, CGo requirement, or protocol-specific dynamic library; the executable will be larger.
- This initial integration supports TCP transport only. Other Xray transports and UDP application forwarding are out of scope.
- The existing TUN packet router remains a separate API and is not adapted to this stream outbound.
