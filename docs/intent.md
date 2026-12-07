# Project intent

## Goal

Build a cross-platform VPN client whose first transport is an SSH tunnel. The user will provide an SSH username and either a password or private key. The client will establish SSH forwarding and expose a local HTTP proxy that sends traffic through that SSH connection.

## Current iteration

The application uses Wails to host the shared HTML/CSS/JavaScript interface in the platform webview and bind its actions to Go services. The Home screen can save and control multiple HTTP CONNECT inbound listeners and SSH outbound configurations, select an outbound route per inbound, and always offers `DefaultRoute` for direct system networking. Users can temporarily assign a running inbound as the desktop HTTP/HTTPS proxy; the original system proxy settings are restored when that assignment is cleared, the inbound is stopped, or the application exits. The Traffic monitor groups stream sessions by traffic type and identifier (the destination host for proxy connections), then presents each retained connection in a group details view. Users can configure the retained traffic entry count independently from the router relay copy buffer size. The HTTP CONNECT inbound, direct system route, and SSH TCP forwarding outbound are implemented. SSH uses a configurable pool of up to ten independently authenticated transports, selects the least-loaded healthy transport for each destination, periodically checks each transport, and verifies host keys against the user's OpenSSH `known_hosts` file.

## Product principles

- Keep interface, lifecycle, configuration, and transport code separate.
- Keep OS-specific behavior behind narrow adapters.
- Never persist passwords or private key material. The current UI clears credentials after submission; future secret storage requires a separately reviewed design.
- Persist only non-secret inbound/outbound settings and route selections in webview local storage. DefaultRoute means the normal system network path and does not involve an outbound tunnel.
- Make lifecycle state observable and explicit: idle, connecting, connected, disconnecting, failed.
- Keep transport and proxy implementations replaceable so later protocols can share the GUI and lifecycle.
- Document architectural decisions and update this intent as scope changes.

## Initial acceptance criteria

- A user can launch the app and control it from a native desktop window on supported platforms.
- The UI accepts SSH host, port, username, password or private key, pool size, and health-check interval and provides connect/disconnect controls.
- The UI persists non-secret SSH settings; credentials are passed to the service transiently and held only in memory while connected.
- The UI provides Home, Logs, and Settings pages through an icon-only left navigation bar.
- Home provides inbound and outbound configuration lists, with Inbounds and Outbounds in the side navigation and dedicated add forms. Inbounds have a saved desired enabled state and default to `DefaultRoute`, even when no SSH outbound exists.
- Logs are structured, colored by severity, and retained in a bounded rotating memory buffer.
- Configuration changes are logged without including user-provided names or credentials, and unread entries are marked with a Logs navigation badge.
- Windows launches without a console window by default; `--console` opts into console output.
- The Home inbound controls can temporarily assign a listener as the system proxy and restore the previous system proxy when the inbound stops or the application exits.
- Home inbound controls can copy the local HTTP proxy endpoint, using loopback when the listener is bound to a wildcard address.
- Secrets are not written to disk.
- The app builds with the Go SDK recorded in `go.mod`.
