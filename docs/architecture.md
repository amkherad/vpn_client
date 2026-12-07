# Architecture

## Current shape

`main` composes an `App`, a `TunnelProvider`, and a Wails desktop application. The static GUI is embedded in the binary and rendered in a platform webview. `UIService` exposes snapshot, connect, and disconnect methods through generated Wails bindings; no local HTTP server is opened.

Logging uses Go's structured `slog` API. A bounded `LogBuffer` ring handler retains recent entries in memory, caps each stored message, and serves incremental pages to the Logs screen. An optional text handler mirrors records to stderr only when `--console` is supplied. Windows builds use the GUI subsystem by default and allocate a console at startup only for that flag.

UI configuration changes are recorded through an allowlisted `UIService.LogUIEvent` method. It accepts only event codes and logs fixed messages, so user-controlled names and credential fields never enter logs. The Logs navigation badge counts newly observed entries while that page is not open and clears when the user visits Logs.

## Stream routing core

The transport-neutral `routing` package has separate `StreamInbound` and `StreamOutbound` contracts built around `net.Conn`. `Router` starts outbounds before the inbound, selects a route through `RouteSelector`, dials before accepting the inbound protocol handshake, and forwards with a bounded-memory bidirectional relay. Sessions are tracked and capped; shutdown stops the inbound first, allows a grace period, then cancels and closes remaining session connections before closing outbounds. Packet interfaces such as TUN/TAP are intentionally outside this package and must not be adapted to `net.Conn`.

`routing/httpconnect` implements an HTTP CONNECT inbound, and `routing/direct` implements `DefaultRoute` using the operating system's TCP routing. The `proxy` package owns `InboundRuntime` and starts one transport-neutral router per enabled inbound. Platform proxy-setting adapters live in `proxy/systemproxy`; the UI service coordinates those adapters and the runtime. The current HTTP implementation supports CONNECT tunnels; plain HTTP absolute-form proxy requests are not supported yet. `outbound/ssh` implements `routing.StreamOutbound` and maintains a configurable pool (1–10) of SSH clients. Each route dial chooses the least-loaded healthy client; periodic OpenSSH keepalive requests detect dead clients, which are closed and replenished. SSH host keys are verified using the user's OpenSSH `known_hosts` file. SSH credentials are accepted through transient Wails method arguments and retained only in the live pool; saved browser configuration contains no secret fields. Inbound routers reference managed SSH outbounds through a runtime adapter that does not own their lifecycle.

The Traffic monitor reads transport-neutral `ConnectionSnapshot` events emitted by each router session. Snapshots include a type-specific grouping identifier (the normalized destination host by default; an inbound can provide `traffic_identifier` metadata to override it), inbound, selected outbound/route, destination, available socket addresses, state, timestamps, and failure details. The UI runtime retains a configurable number of recent sessions (default 2,000), evicting the least recently updated records. The monitor groups sessions by traffic type and identifier, sorts groups by latest activity, and shows individual sessions on the group details page. The retention count is stored in webview local storage and applies to in-memory history for the current application run. It is independent of `RouterConfig.CopyBufferSize`, which bounds the temporary copy buffer used in each relay direction.

The UI service owns a platform-specific `proxy/systemproxy.Controller`. It captures the current user's proxy state once, applies the selected local inbound, and restores the captured state when the user clears the setting, stops that inbound, or the application exits. The Windows adapter uses the current user's Internet Settings; macOS uses `networksetup`; Linux currently supports GNOME-compatible desktops through `gsettings`. Unsupported desktop environments return an error without changing application state.

The Home screen shows only the inbound list, each listener's runtime status, and a start/stop control. Configuration and route selection live on the Inbounds sidebar page; SSH settings live on Outbounds. Non-secret configuration fields, desired inbound enabled states, and per-inbound route selections are stored in webview local storage. Each inbound defaults to `DefaultRoute`, which remains available when no SSH outbound exists and represents the operating system's normal network path. Credentials are deliberately excluded from saved configurations.

The GUI uses HTML/CSS/JavaScript in the native desktop window to keep presentation cross-platform. System proxy changes are isolated behind the `proxy/systemproxy.Controller` platform adapters and do not leak OS APIs into `App` or tunnel configuration. Future tray integration and OS credential storage must follow the same adapter boundary.

## Planned boundaries

- `App`: lifecycle orchestration and state snapshots.
- `TunnelProvider`: protocol connection and disconnection contract.
- `UIService`: Wails binding adapter for UI actions; it must not implement transport logic.
- `proxy`: active HTTP CONNECT inbound runtimes and bounded traffic history.
- `proxy/systemproxy.Controller`: temporary current-user HTTP/HTTPS proxy settings, with original state restored on clear, inbound stop, or service shutdown.
- `LogBuffer`: bounded in-memory rotating log store and `slog.Handler` target.
- `Logger`: structured application and tunnel lifecycle diagnostics. Never include credential values or raw connection configuration.
- `ConfigRepository`: future native persistence for non-secret settings; current GUI configuration storage uses webview local storage.
- `SecretStore`: future platform-specific secret storage, only after an explicit design decision (not implemented).
- `ProxyServer`: future local HTTP proxy abstraction, preferably separate from SSH transport so either component can be tested and replaced independently.

The SSH pool owns its background health and reconnect loop independently of individual inbound router request contexts. Shutdown stops inbound routers first, then closes each SSH pool and its transports.

## Building

With Go and the Wails v3 CLI installed, run `wails3 build` from the repository root. The root `Taskfile.yml` delegates to `go build`; build on each target platform with that platform's required webview and compiler prerequisites.

## Security notes

- Do not log passwords, private keys, or serialized connection configuration.
- Do not save credentials in application preferences.
- Validate host, port, authentication selection, and key parsing at the application boundary when a real provider is added.
