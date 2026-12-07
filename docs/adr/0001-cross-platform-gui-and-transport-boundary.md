# ADR 0001: Cross-platform GUI and transport boundary

- Status: Superseded by ADR 0002
- Date: 2026-12-07

## Context

The project needs a cross-platform GUI and will grow to support SSH authentication and local HTTP proxy forwarding. The current repository is an otherwise empty Go module. Tying lifecycle and protocol behavior to one operating system or UI toolkit would make later platform support harder.

## Decision

Use Go and Wails for the application, with an embedded HTML/CSS/JavaScript GUI hosted in the platform webview. Expose UI operations through Wails service bindings. Keep lifecycle orchestration in an application layer and define a `TunnelProvider` interface for protocol work. The first implementation is an explicit unavailable stub; the GUI reports the missing functionality instead of simulating success. Keep credentials transient and do not persist them.

## Consequences

- The same GUI can run across desktop platforms with supported webviews.
- The window is native while its contents use web technologies rather than OS-native widgets.
- SSH authentication and HTTP proxy behavior remain unimplemented in this iteration.
