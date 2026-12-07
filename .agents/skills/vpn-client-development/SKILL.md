# VPN client development

Use this project guidance when extending the VPN client.

## Required design rules

- Read `docs/intent.md`, `docs/architecture.md`, and relevant ADRs before changing boundaries or product scope.
- Keep user interface and platform APIs out of protocol/domain logic.
- Keep SSH and local HTTP proxy as replaceable components behind interfaces.
- Never persist or log passwords/private key data. Preferences may contain non-secret connection labels and settings only.
- Use the shared structured `slog` logger for diagnostics; do not create ad hoc unbounded log collections or log raw tunnel configuration.
- Keep log records bounded and avoid storing arbitrary attributes that may contain secrets.
- Keep Windows GUI builds on the `windowsgui` subsystem; expose console output only through the `--console` option.
- Never report connected until SSH forwarding and the local proxy are both live and usable.
- Use Wails-generated bindings for frontend-to-Go calls; do not add a local HTTP API for frontend actions.
- Regenerate bindings with `wails3 generate bindings -d web/bindings -b -i ./...` after changing bound service methods or models.
- Update intent/architecture and add an ADR when a lasting architecture decision changes.

## Current implementation facts

- The GUI is embedded static HTML/CSS/JavaScript under `web/` and hosted in a Wails desktop window.
- `UIService` is the Wails binding adapter for UI actions.
- `App` owns the lifecycle snapshot and calls `TunnelProvider`.
- SSH TCP forwarding is implemented in `outbound/ssh`; keep it behind `routing.StreamOutbound` and verify host keys with OpenSSH `known_hosts`.
- Credentials are submitted transiently and cleared from the form after the response.
- `LogBuffer` is a bounded rotating in-memory store; the Logs screen reads entries incrementally.
- Traffic snapshots expose a normalized destination-host identifier for stream proxy sessions. The monitor groups by traffic type and identifier; its configurable session-history count is independent of the router's relay copy-buffer size.
- HTTP proxy lifecycle code is in `proxy/`; platform system-proxy adapters are in `proxy/systemproxy/`.
- The transport-neutral stream routing core lives in `routing/`; it must not import HTTP, SSH, Wails, or packet VPN implementations.
- Layer-3 TUN traffic uses `routing/packet` and `inbound/tun`; never wrap raw IP packets in `net.Conn`. SSH port forwarding is stream-only and is not a packet outbound.

## Near-term implementation order

1. Define provider lifetime, cancellation, repeated start/stop, and shutdown semantics.
2. Implement and independently validate the local HTTP proxy listener.
3. Preserve transient-only SSH credentials, bounded pool sizes (1–10), health intervals of at least 500ms, and orderly pool shutdown.
4. Add configuration validation and lifecycle error reporting without exposing secrets.
5. Add platform adapters only for OS-specific features such as launch-on-login, tray controls, or system proxy settings.

## Routing core rules

- Implement future transports through `StreamInbound` and `StreamOutbound`; keep route selection independent of transport details.
- Keep packet interfaces separate from `net.Conn` stream routing.
- Preserve inbound ownership and close each accepted connection exactly once through the router session lifecycle.
- Keep selector and dial failures local to a session and reject that connection without stopping the inbound.
- Keep shutdown ordered: inbound first, drain/force-close sessions, then outbounds.
