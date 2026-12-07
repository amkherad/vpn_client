# ADR 0005: GUI-managed inbound and outbound configurations

- Status: Accepted
- Date: 2026-12-07

## Context

The Home page needs to expose the modular routing model to users before protocol implementations are available. Users need to configure multiple local HTTP proxy inbounds and SSH outbounds, and choose where each inbound routes traffic.

## Decision

Add Home page cards for inbound and outbound configurations, plus dedicated add pages for HTTP proxy listener details and SSH server/authentication details. Save non-secret settings and per-inbound route selections in webview local storage. Keep passwords and private keys out of persisted configuration. Always expose `DefaultRoute`, which denotes the operating system's normal network connection and requires no configured VPN outbound. Configuration screens do not imply that HTTP or SSH functionality is implemented.

## Consequences

- Users can prepare multiple configurations and route selections without starting network listeners or tunnels.
- DefaultRoute provides direct system networking even when SSH outbounds exist.
- Configuration persistence is currently browser/webview scoped; native storage migration can be done later without changing routing semantics.
- Credentials must be supplied through a future session-only connection flow or a separately designed secure store.
