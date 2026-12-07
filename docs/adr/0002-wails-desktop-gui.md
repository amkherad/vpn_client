# ADR 0002: Wails desktop GUI

- Status: Accepted
- Date: 2026-12-07

## Context

The initial GUI was served from a loopback HTTP server and required the user to open a browser. The product is intended to be a cross-platform desktop VPN client, and the existing frontend is already HTML, CSS, and JavaScript.

## Decision

Use Wails v3 to host the shared frontend in a native desktop window. Embed the `web/` assets in the Go binary and expose UI operations through generated Wails service bindings. The UI service delegates to the application lifecycle layer. Do not start a standalone HTTP server for the frontend.

## Consequences

- The app opens in a desktop window and does not require a separate browser or loopback port.
- Frontend code can be reused across supported desktop platforms; window and webview support still depends on platform prerequisites.
- The window is native, while its content is rendered with web technologies rather than OS-native widgets.
- Wails-generated bindings must be regenerated after changing exposed Go service methods or their models.
- SSH and HTTP proxy implementations remain unimplemented in this iteration.
