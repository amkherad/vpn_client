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
- Use dedicated add/edit pages with a back action to the related list; do not put add/edit forms inline in lists.
- Keep the GUI cross-platform: isolate operating-system behavior behind platform adapters and keep the shared Wails HTML/CSS/JavaScript UI platform-neutral.
- Preserve the single-binary goal. Protocol implementations must not require protocol-specific DLLs, helper executables, or CGo unless the user explicitly changes this constraint.
- Treat `DefaultRoute` as direct operating-system networking, always available without a configured outbound.
- Keep stream traffic (`net.Conn`) and packet traffic (whole IP packets) on separate interfaces and pipelines.

## Current implementation facts

- The GUI is embedded static HTML/CSS/JavaScript under `web/` and hosted in a Wails desktop window.
- `UIService` is the Wails binding adapter for UI actions.
- `App` owns the lifecycle snapshot and calls `TunnelProvider`.
- SSH TCP forwarding is implemented in `outbound/ssh`; keep it behind `routing.StreamOutbound` and verify host keys with OpenSSH `known_hosts`.
- Supported outbound types include SSH, WireGuard, OpenVPN, Shadowsocks, IKEv2/IPsec, and Xray VLESS/REALITY; check each ADR for implemented scope and constraints before changing a protocol.
- SSH pool size defaults to one and is bounded at ten; the health-check interval cannot be below 500ms. Select the primary healthy SSH transport and switch to another only when that transport is unhealthy; reconnect unhealthy or hung transports.
- Credentials are submitted transiently and cleared from the form after the response.
- `LogBuffer` is a bounded rotating in-memory store; the Logs screen reads entries incrementally.
- Traffic snapshots expose a normalized destination-host identifier for stream proxy sessions. The monitor groups by traffic type and identifier; its configurable session-history count is independent of the router's relay copy-buffer size.
- HTTP proxy lifecycle code is in `proxy/`; platform system-proxy adapters are in `proxy/systemproxy/`.
- The transport-neutral stream routing core lives in `routing/`; it must not import HTTP, SSH, Wails, or packet VPN implementations.
- Layer-3 TUN traffic uses `routing/packet` and `inbound/tun`; never wrap raw IP packets in `net.Conn`. SSH port forwarding is stream-only and is not a packet outbound.
- Routes have integer priorities from -100000 to 100000; the highest-priority overlapping route is active and lower-priority overlaps are disabled/greyed in the UI. An inbound with no enabled route uses `DefaultRoute`.
- Settings include run-at-user-login and a configurable tray icon. With the tray enabled, closing hides the window; with it disabled, closing exits. See ADRs 0017 and 0018.
- GitHub Actions runs `go test ./...` for pull requests targeting `main` and pushes to `main`; pushing any tag builds platform binaries and creates a release named after that tag.
- Keep operational logs structured, bounded, and secret-free. User-controlled values and credentials must not be emitted in event logs.

## Durable user preferences

- The user expects project decisions and facts to persist in `.agents` guidance and `/docs` intent, architecture, and ADR records instead of relying on chat history.
- The user prefers compact GUI views, dark theme by default, icon-only left navigation, and no text selection outside log entries.
- Home shows inbounds only, with compact entries, clear status colors, and red stop controls; inbound/outbound configuration belongs in Network Configuration.
- The Logs view follows new entries while scrolled to the bottom and pauses when the user scrolls up, offering an icon-only return-to-latest control. Unread logs are indicated by a navigation badge.
- Traffic monitoring groups connections by a stable type-specific identifier (proxy connections by host); process details are looked up only when requested and cached.
- Treat current `docs/intent.md`, `docs/architecture.md`, and accepted ADRs as the durable source of truth; reconcile contradictions rather than appending duplicate chat transcripts.

## Implementation workflow

- Inspect current code and docs before changing existing behavior; earlier chat requests may describe superseded UI or architecture.
- Keep lifecycle and configuration errors visible with useful structured context while redacting credentials and private configuration.
- For platform features such as launch-on-login, tray controls, and system proxy settings, use the existing platform adapter/package boundary and update its ADR when behavior changes.
- When changing bound service methods or models, regenerate Wails bindings and verify the application build as appropriate for the requested change.

## Routing core rules

- Implement future transports through `StreamInbound` and `StreamOutbound`; keep route selection independent of transport details.
- Keep packet interfaces separate from `net.Conn` stream routing.
- Preserve inbound ownership and close each accepted connection exactly once through the router session lifecycle.
- Keep selector and dial failures local to a session and reject that connection without stopping the inbound.
- Keep shutdown ordered: inbound first, drain/force-close sessions, then outbounds.
