# ADR 0015: Pure-Go IKEv2/IPsec outbound

## Status

Accepted

## Decision

Add IKEv2/IPsec as a selectable outbound implementing the existing stream outbound interface. Use `github.com/n0madic/go-ipsec` to run IKEv2 negotiation and ESP in userspace, without CGo, a helper process, a host TUN device, or protocol-specific dynamic libraries.

Support EAP-MSCHAPv2 username/password and pre-shared-key authentication. For EAP, validate the server certificate with the platform trust roots or an optional user-selected PEM CA bundle, and allow the expected server identity to be configured. PSK mode requires a local IKE identity. Credentials are passed to the Go service when connecting and are never persisted. The configured server endpoint, authentication mode, identities, and optional CA path are non-secret settings.

The outbound exposes TCP streams. It resolves destination hostnames with the IKE client's resolver so DNS queries use the tunnel, then opens the requested TCP connection through the userspace IPsec netstack. The IKE client handles NAT traversal, peer liveness, rekeying, and reconnects. The UI reports connection status and assigned tunnel addresses.

## Consequences

- Existing stream routes and HTTP CONNECT inbounds can use the IKEv2 outbound without protocol-specific router changes.
- The app remains buildable with `CGO_ENABLED=0` and does not add an IPsec DLL or external executable.
- The implementation does not install host routes or expose a packet interface. The current TUN inbound cannot use this outbound until packet routing is integrated separately.
- The client library currently supports EAP-MSCHAPv2 and PSK with its implemented IKE/ESP cipher suites; other IKE authentication methods and UDP application forwarding are outside this milestone.
