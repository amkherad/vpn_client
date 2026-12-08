# ADR 0018: Make the system tray behavior configurable

## Status

Accepted

## Context

The application currently keeps running when the main window closes and uses the system tray to restore the window or exit. Some users prefer closing the window to end the application and do not want a tray icon.

## Decision

Add a Settings option to show or hide the system tray icon. The preference is stored in webview local storage and applied to the Wails tray at startup. When enabled, closing the main window hides it and keeps the application running. When disabled, closing the main window quits the application. The default is enabled to preserve the existing behavior.

## Consequences

- Users who disable the tray must launch the application again after closing its main window.
- The tray menu remains the normal way to restore or quit the background application while the option is enabled.
- Tray preference storage follows the existing local webview preference pattern.
