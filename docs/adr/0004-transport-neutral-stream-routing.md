# ADR 0004: Transport-neutral stream routing

- Status: Accepted
- Date: 2026-12-07

## Context

The VPN client will combine independently replaceable ways to accept traffic and transport traffic to a destination. Stream connections and packet interfaces have different lifecycle and data models; treating TUN/TAP packets as ordinary `net.Conn` streams would create an incorrect abstraction.

## Decision

Add a standalone `routing` Go package for stream traffic only. It owns plugin lifecycle, outbound lookup, route selection, concurrency limits, session cleanup, and a bidirectional stream relay. Inbound implementations own their protocol handshake and expose an `InboundConnection`; outbound implementations own transport-specific dialing. The router depends only on these interfaces and standard library networking types. Packet routing remains a separate future architecture.

## Consequences

- HTTP proxy, SOCKS, direct TCP, and SSH implementations can be added independently without adding their protocol logic to the router.
- The first fixed selector handles the current one-inbound/one-outbound milestone while keeping policy selection behind an interface.
- Half-close is preserved where a connection supports `CloseWrite`; transports without it use a full-close fallback on EOF.
- The routing package has no dependency on the GUI or Wails application.
