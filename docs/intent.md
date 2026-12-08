# Project intent

## Goal

Build a cross-platform VPN client whose first transport is an SSH tunnel. The user will provide an SSH username and choose password, pasted private key, private key file, or SSH agent authentication. The client will establish SSH forwarding and expose a local HTTP proxy that sends traffic through that SSH connection.

## Current iteration

The application uses Wails to host a shared, platform-neutral HTML/CSS/JavaScript interface in the platform webview and bind its actions to Go services. The Home screen lists inbound listeners and their state; configuration is managed on dedicated pages. Inbounds and outbounds are listed under tabs in Network Configuration alongside Routes. Routes pair an inbound with an outbound, can be enabled or disabled, and have integer priorities from -100000 to 100000; when routes overlap, the highest priority wins and lower-priority overlaps are inactive in the UI. An inbound without an enabled route always uses `DefaultRoute`, which represents direct operating-system networking and is always available without a configured outbound. Users can temporarily assign a running inbound as the desktop HTTP/HTTPS proxy; the original system proxy settings are restored when that assignment is cleared, the inbound is stopped, or the application exits. The inbound editor can save HTTP CONNECT or Linux TUN configurations; TUN configuration records its interface name, MTU, IPv4/IPv6 addresses, routes, and excluded transport endpoint IPs. Network configuration includes a DNS tab for multiple enabled/disabled relay profiles with upstream DNS endpoints ordered by descending priority, each assigned to an outbound; inbound configurations can select a profile or leave DNS unassigned. DNS relay settings are currently persisted as configuration only, pending runtime forwarding support. TUN addresses and routes may be left blank; saving with no address generates and persists a random private IPv4 `/24` interface address, while routes remain empty. TUN entries remain inactive in the UI until a packet-capable outbound is available because SSH port forwarding carries TCP streams only. The Traffic monitor groups stream sessions by traffic type and stable identifier (the destination host for proxy connections), then presents retained connections on a group details page. Users can search and filter traffic and configure the retained traffic entry count independently from the router relay copy buffer size. Process details are looked up only on request and cached. Stream traffic is counted in each connection snapshot and aggregated into overall, per-inbound, and per-outbound cumulative totals, plus active-session totals; the Home page displays current totals and Settings can reset cumulative totals. These counters are in memory for the current application run. The HTTP CONNECT inbound, direct system route, SSH TCP forwarding outbound, and Linux TUN packet ingress are implemented. Available outbound types include SSH, WireGuard, OpenVPN, Shadowsocks, IKEv2/IPsec, and Xray VLESS/REALITY; each is implemented in-process without protocol-specific DLLs or helper executables. SSH uses a configurable pool of up to ten independently authenticated transports, defaults to one connection, selects the primary healthy transport, switches to another when it becomes unhealthy, periodically checks transport health, reconnects hung/unhealthy transports, and verifies host keys against the user's OpenSSH `known_hosts` file. TUN uses a separate packet router and can configure IPv4/IPv6 addresses and routes, but system-wide forwarding requires a packet-capable outbound; SSH remains stream-only.

The app uses `assets/logo.svg` for its brand and favicon, with a PNG rendered from the same source for native app and tray icons. Selecting the tray icon or Open VPN Client brings the main connection-control window forward. Launching the application again activates the existing window instead of creating another process. Run-at-login is configurable in Settings. The tray icon is enabled by default and can be disabled in Settings; when enabled, closing the window hides it, and when disabled, closing the window exits and runs cleanup.

## OpenVPN outbound

OpenVPN is available as a selectable outbound alongside SSH and WireGuard. It loads a user-selected `.ovpn` file through a native file picker, supports modern OpenVPN 2.6+ TLS profiles over TCP or UDP, uses the server's pushed tunnel addresses and DNS in the userspace stack, and reconnects after server restart events. Certificate and private-key references are resolved relative to the selected profile. The saved UI configuration contains the profile path and display metadata only; username/password credentials are sent transiently and requested again after restart if the profile uses them. The implementation uses a pure-Go OpenVPN client and does not add CGo, an OpenVPN executable, a dynamic OpenVPN library, a host TUN driver, or host route changes. Compression, TAP, static-key-only, and CBC-only profiles are rejected because the selected client library does not implement them. See [ADR 0013](adr/0013-pure-go-openvpn-outbound.md).

Shadowsocks is available as a selectable stream outbound alongside SSH, WireGuard, and OpenVPN. Users configure the server host, port, AEAD method, and password. The password is only sent to the Go service at connect time and is never saved; after restart it is requested again as needed by enabled inbound routes. TCP destinations use the common AES-GCM and ChaCha20-IETF-Poly1305 methods. The implementation is pure Go and adds no CGo, helper executable, or protocol-specific DLL. UDP association, Shadowsocks 2022, and packet-based TUN forwarding are not part of this iteration. See [ADR 0014](adr/0014-pure-go-shadowsocks-outbound.md).

## Product principles

- Keep interface, lifecycle, configuration, and transport code separate.
- Keep OS-specific behavior behind narrow adapters.
- Never persist passwords or private key material. The current UI clears credentials after submission; future secret storage requires a separately reviewed design.
- Persist non-secret inbound, outbound, and named route settings in webview local storage. DefaultRoute means the normal system network path and does not involve an outbound tunnel.
- Keep route priorities within -100000..100000 and make the highest-priority overlapping route the only active route.
- Use dedicated add/edit pages with a back button to the related list instead of inline forms.
- Default to the dark theme; keep navigation icon-only and text selection disabled except in log entries.
- Use compact layouts for traffic and network usage views. Resolve client process information only when the user asks to view it and cache the result.
- Make lifecycle state observable and explicit: idle, connecting, connected, disconnecting, failed.
- Keep transport and proxy implementations replaceable so later protocols can share the GUI and lifecycle.
- Document architectural decisions and update this intent as scope changes.

## Initial acceptance criteria

- A user can launch the app and control it from a native desktop window on supported platforms.
- The UI accepts SSH host, port, username, one of four authentication methods (password, pasted private key, private key file, or SSH agent), pool size, and health-check interval and provides connect/disconnect controls.
- The UI persists non-secret SSH settings; credentials are passed to the service transiently and held only in memory while connected.
- The UI provides Home, Logs, Settings, Traffic Monitor, and Network Configuration pages through an icon-only left navigation bar; navigation also includes a theme toggle at the bottom.
- Home lists inbounds with status and connection controls. Network Configuration has Inbounds, Outbounds, Routes, and DNS tabs. Add and edit operations use dedicated pages with a back button. Inbounds have a saved desired enabled state and use `DefaultRoute` when no enabled route matches, even when no outbound exists.
- Logs are structured, colored by severity, and retained in a bounded rotating memory buffer.
- Configuration changes are logged without including user-provided names or credentials, and unread entries are marked with a Logs navigation badge.
- Windows launches without a console window by default; `--console` opts into console output.
- The Home inbound controls can temporarily assign a listener as the system proxy and restore the previous system proxy when the inbound stops or the application exits.
- Home inbound controls can copy the local HTTP proxy endpoint, using loopback when the listener is bound to a wildcard address.
- Secrets are not written to disk.
- The app builds with the Go SDK recorded in `go.mod`.

IKEv2/IPsec is available as a selectable stream outbound. It uses a userspace Go IKEv2 and ESP client, with EAP-MSCHAPv2 or PSK authentication. Credentials stay in memory and are requested when the outbound connects; server certificate verification uses system roots or an optional PEM CA file for EAP. Destination DNS queries use the VPN's pushed DNS resolver (or the client's fallback) and TCP streams use the existing outbound interface. This does not install a TUN device or change host routes, so it does not activate packet-based TUN inbound routing. See [ADR 0015](adr/0015-pure-go-ikev2-ipsec-outbound.md).

Xray VLESS / REALITY is available as an in-process selectable stream outbound. It supports the TCP transport, REALITY SNI/public key/short ID/fingerprint settings, VLESS UUID authentication, and optional XTLS Vision flow. The UUID stays transient and is never saved in the browser configuration. The selected Xray Core packages are linked into the application, adding no CGo requirement, helper executable, or protocol-specific DLL; binary size increases. This outbound handles TCP streams and does not provide raw packet routing for TUN. See [ADR 0016](adr/0016-xray-vless-reality-outbound.md).
