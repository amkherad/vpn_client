# ADR 0003: Bounded logging and optional console

- Status: Accepted
- Date: 2026-12-07

## Context

The desktop application needs diagnostics that can be inspected without a terminal, while avoiding unbounded memory growth. Desktop launches should not display a console window by default.

## Decision

Use Go's structured `slog` API with a bounded rotating in-memory `LogBuffer`. Cap both retained entry count and message length, allow the user to select a supported buffer capacity in Settings, and expose recent records incrementally to the Logs page. Render severity with distinct colors and keep log fields limited to safe, purposeful metadata. On Windows, build with the GUI subsystem and call `AllocConsole` only when `--console` is provided; only then attach a text handler that mirrors logs to stderr.

## Consequences

- Logs remain available in the app without writing diagnostic files to disk.
- Memory use has a fixed upper bound based on buffer capacity and message truncation.
- The console is opt-in for Windows desktop launches. On Unix-like systems, `--console` mirrors to inherited stderr; a separate terminal window is platform-specific and is not launched by this shared implementation.
- Future log persistence or export requires a separate design covering redaction and retention.
