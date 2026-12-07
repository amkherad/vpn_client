# Architecture

## Current shape

`main` composes an `App`, a `TunnelProvider`, and a Wails desktop application. The static GUI is embedded in the binary and rendered in a platform webview. `UIService` exposes snapshot, connect, and disconnect methods through generated Wails bindings; no local HTTP server is opened.

Logging uses Go's structured `slog` API. A bounded `LogBuffer` ring handler retains recent entries in memory, caps each stored message, and serves incremental pages to the Logs screen. An optional text handler mirrors records to stderr only when `--console` is supplied. Windows builds use the GUI subsystem by default and allocate a console at startup only for that flag.

`App` owns lifecycle state and depends on the `TunnelProvider` interface. The current `UnavailableTunnelProvider` deliberately returns an explanatory error. A future SSH implementation will own SSH authentication and local forwarding behind this boundary; it must return the local HTTP proxy address only after both SSH and the proxy listener are ready.

The GUI uses HTML/CSS/JavaScript in the native desktop window to keep presentation cross-platform. Any future tray integration, system proxy configuration, or OS credential store must be introduced through platform adapters and must not leak OS APIs into `App` or tunnel configuration.

## Planned boundaries

- `App`: lifecycle orchestration and state snapshots.
- `TunnelProvider`: protocol connection and disconnection contract.
- `UIService`: Wails binding adapter for UI actions; it must not implement transport logic.
- `LogBuffer`: bounded in-memory rotating log store and `slog.Handler` target.
- `Logger`: structured application and tunnel lifecycle diagnostics. Never include credential values or raw connection configuration.
- `ConfigRepository`: future non-secret preferences only (not implemented).
- `SecretStore`: future platform-specific secret storage, only after an explicit design decision (not implemented).
- `ProxyServer`: future local HTTP proxy abstraction, preferably separate from SSH transport so either component can be tested and replaced independently.

The current provider contract is an initial seam. Before adding concurrency or reconnect support, define cancellation, long-lived context ownership, duplicate requests, and shutdown semantics. Request contexts must not own a tunnel beyond the request that starts it.

## Building

With Go and the Wails v3 CLI installed, run `wails3 build` from the repository root. The root `Taskfile.yml` delegates to `go build`; build on each target platform with that platform's required webview and compiler prerequisites.

## Security notes

- Do not log passwords, private keys, or serialized connection configuration.
- Do not save credentials in application preferences.
- Validate host, port, authentication selection, and key parsing at the application boundary when a real provider is added.
