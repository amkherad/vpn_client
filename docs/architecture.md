# Architecture

## Current shape

`main` composes an `App`, a `TunnelProvider`, and a Wails desktop application. The static GUI is embedded in the binary and rendered in a platform webview. `UIService` exposes snapshot, connect, and disconnect methods through generated Wails bindings; no local HTTP server is opened.

Logging uses Go's structured `slog` API. A bounded `LogBuffer` ring handler retains recent entries in memory, caps each stored message, and serves incremental pages to the Logs screen. An optional text handler mirrors records to stderr only when `--console` is supplied. Windows builds use the GUI subsystem by default and allocate a console at startup only for that flag.

UI configuration changes are recorded through an allowlisted `UIService.LogUIEvent` method. It accepts only event codes and logs fixed messages, so user-controlled names and credential fields never enter logs. The Logs navigation badge counts newly observed entries while that page is not open and clears when the user visits Logs.

## Stream routing core

The webview stores named route records separately from inbound and outbound configurations. A route pairs one inbound with one outbound and can be enabled or disabled. An enabled route selects its configured outbound; missing, disabled, or invalid routes resolve to `DefaultRoute`. Existing per-inbound outbound selections are migrated to route records when the UI loads.

The transport-neutral `routing` package has separate `StreamInbound` and `StreamOutbound` contracts built around `net.Conn`. `Router` starts outbounds before the inbound, selects a route through `RouteSelector`, dials before accepting the inbound protocol handshake, and forwards with a bounded-memory bidirectional relay. Sessions are tracked and capped; shutdown stops the inbound first, allows a grace period, then cancels and closes remaining session connections before closing outbounds. Raw IP traffic uses the separate `routing/packet` pipeline: `packet.Inbound` reads/writes whole IP packets, `packet.Outbound` consumes packets and emits packet responses, and `packet.Router` bounds queued packet processing and worker concurrency. Packet interfaces are never adapted to `net.Conn`.

`routing/httpconnect` implements an HTTP CONNECT inbound, and `routing/direct` implements `DefaultRoute` using the operating system's TCP routing. The `proxy` package owns `InboundRuntime` and starts one transport-neutral router per enabled inbound. Platform proxy-setting adapters live in `proxy/systemproxy`; the UI service coordinates those adapters and the runtime. The current HTTP implementation supports CONNECT tunnels; plain HTTP absolute-form proxy requests are not supported yet. `outbound/ssh` implements `routing.StreamOutbound` and maintains a configurable pool (1–10) of SSH clients. Each route dial chooses the least-loaded healthy client; periodic OpenSSH keepalive requests detect dead clients, which are closed and replenished. SSH host keys are verified using the user's OpenSSH `known_hosts` file. Authentication supports passwords, pasted private keys, private key files, and the local SSH agent. With private key file authentication and no selected file, the outbound loads usable default identities from the user's `.ssh` directory (`id_ed25519`, `id_ecdsa`, and `id_rsa`). Credentials and key contents are passed transiently and saved browser configuration contains no secrets. Inbound routers reference managed SSH outbounds through a runtime adapter that does not own their lifecycle.
`inbound/tun` creates a Linux Layer-3 device with the `songgao/water` TUN library, configures MTU, interface addresses, and explicit routes using `ip`, and feeds IPv4/IPv6 packets to `routing/packet`. A default route requires explicit excluded transport endpoint IPs; these are installed through the original route before tunnel routes to avoid feeding the tunnel's own transport back into TUN. TUN currently has no packet-capable outbound implementation. The existing SSH port-forwarding pool is stream-only and cannot carry arbitrary IP packets; selecting it as a packet outbound would be invalid. A remote packet encapsulation protocol or a defined IP-to-stream stack is required before this can provide system-wide internet connectivity.

The inbound editor stores TUN interface name, MTU, interface CIDRs, route CIDRs, and excluded endpoint IPs independently of HTTP listener settings. Saved TUN entries are displayed as configured but inactive; they are not sent through the HTTP runtime API or exposed to the system-proxy controls. The UI enables TUN runtime controls only after a packet-capable outbound and packet-router lifecycle integration exist. Network configuration also has a DNS tab with persisted named DNS relay profiles, each containing enabled state and ordered upstream endpoint/outbound/priority entries. Inbounds can optionally select a DNS profile; no selection means system-default DNS. These DNS records are configuration-only until a DNS relay runtime is implemented.

The Traffic monitor reads transport-neutral `ConnectionSnapshot` events emitted by each router session. Snapshots include a type-specific grouping identifier (the normalized destination host by default; an inbound can provide `traffic_identifier` metadata to override it), inbound, selected outbound/route, destination, available socket addresses, state, timestamps, and failure details. The UI runtime retains a configurable number of recent sessions (default 2,000), evicting the least recently updated records. The monitor groups sessions by traffic type and identifier, sorts groups by latest activity, and shows individual sessions on the group details page. The retention count is stored in webview local storage and applies to in-memory history for the current application run. It is independent of `RouterConfig.CopyBufferSize`, which bounds the temporary copy buffer used in each relay direction.

Each stream snapshot also reports uploaded bytes (inbound client toward the selected outbound) and downloaded bytes (outbound toward the inbound client). The runtime aggregates these into cumulative overall totals, per-inbound totals, and per-outbound totals, while calculating current-session totals from active connections. The Home page refreshes these values from the backend. Overall and per-component totals are in memory for the current application run; resetting overall traffic in Settings clears cumulative totals while preserving active connection counters. Packet TUN metrics are currently unavailable because the packet pipeline does not yet expose per-flow attribution.

The UI service owns a platform-specific `proxy/systemproxy.Controller`. It captures the current user's proxy state once, applies the selected local inbound, and restores the captured state when the user clears the setting, stops that inbound, or the application exits. The Windows adapter uses the current user's Internet Settings; macOS uses `networksetup`; Linux currently supports GNOME-compatible desktops through `gsettings`. Unsupported desktop environments return an error without changing application state.

The app brand and favicon use `assets/logo.svg`; its PNG rendering drives the tray and native icon assets. Windows builds embed `build/windows/icon.ico` in architecture-specific `.syso` resources, so the executable shows the app icon. `build/darwin/icons.icns` is provided for Wails macOS app bundles. A standalone Linux ELF binary has no standard embedded application icon; Linux launchers and packages must reference the PNG separately. Run `task icons` after changing the source icon to regenerate the native assets. Wails single-instance handling forwards later launches to the running process, which restores, shows, and focuses its existing control window; activation is also shared by the tray controls. Closing the window hides it while keeping the tray process alive; Quit from the tray menu exits the application and runs normal cleanup.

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
