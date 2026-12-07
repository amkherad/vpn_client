# ADR 0012: Single application instance

## Status

Accepted

## Context

Launching the desktop client again should not create a second VPN client process or duplicate tray icon. When a process already owns the application instance, the new launch should bring the existing control window forward.

## Decision

Use Wails v3 `SingleInstanceOptions` with a stable application identifier. A second launch signals the running process and exits; the first process restores, shows, and focuses its existing window. The same window activation helper is used by the tray actions. A pending activation is retained if a second launch arrives before the initial window has been created.

## Consequences

- The app has one active process per OS user/session according to Wails' platform single-instance lock.
- Re-launching while the window is hidden or minimized restores and focuses that window.
- No second tray icon or duplicate UI service is created.
