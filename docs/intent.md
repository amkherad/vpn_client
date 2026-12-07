# Project intent

## Goal

Build a cross-platform VPN client whose first transport is an SSH tunnel. The user will provide an SSH username and either a password or private key. The client will establish SSH forwarding and expose a local HTTP proxy that sends traffic through that SSH connection.

## Current iteration

This iteration establishes the native desktop GUI and architectural seams only. The application uses Wails to host the shared HTML/CSS/JavaScript interface in the platform webview and bind its actions to Go services. SSH transport and HTTP proxy forwarding are intentionally unavailable; the UI must report that honestly and must never claim a tunnel is connected until the provider actually establishes one.

## Product principles

- Keep interface, lifecycle, configuration, and transport code separate.
- Keep OS-specific behavior behind narrow adapters.
- Never persist passwords or private key material. The current UI clears credentials after submission; future secret storage requires a separately reviewed design.
- Make lifecycle state observable and explicit: idle, connecting, connected, disconnecting, failed.
- Keep transport and proxy implementations replaceable so later protocols can share the GUI and lifecycle.
- Document architectural decisions and update this intent as scope changes.

## Initial acceptance criteria

- A user can launch the app and control it from a native desktop window on supported platforms.
- The UI accepts SSH host, port, username, password or private key and provides connect/disconnect controls.
- The UI reflects lifecycle state and explains that SSH/proxy support is not implemented.
- The UI provides Home, Logs, and Settings pages through an icon-only left navigation bar.
- Logs are structured, colored by severity, and retained in a bounded rotating memory buffer.
- Windows launches without a console window by default; `--console` opts into console output.
- Secrets are not written to disk.
- The app builds with the Go SDK recorded in `go.mod`.
