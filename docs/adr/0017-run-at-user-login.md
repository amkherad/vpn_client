# ADR 0017: Register the application to run at user login

## Status

Accepted

## Context

Users may want the VPN Client available in the background after signing in. The setting must be reversible, apply to the current user without administrator privileges, and work with the platform's normal startup mechanism.

## Decision

Expose a Settings toggle backed by a small `startup` package. The package reads and updates the current user's startup registration using the Windows `Run` registry key, a macOS LaunchAgent plist, or a Linux XDG autostart desktop entry. Unsupported platforms return an explicit error. The registered command launches the current executable without `--console`, preserving the normal hidden-console startup behavior.

The UI reads the platform state when Settings opens and writes changes immediately. The operating system registration is the source of truth; no separate copy of this preference is stored in webview local storage.

## Consequences

- Startup behavior remains user-scoped and can be removed from the same setting.
- The setting takes effect for future logins; enabling it does not start another copy of the running application.
- Moving or replacing the executable after enabling startup can leave a stale path. Disabling and re-enabling the setting updates it to the current executable path.
- Platform-specific details remain outside the UI service and routing code.
