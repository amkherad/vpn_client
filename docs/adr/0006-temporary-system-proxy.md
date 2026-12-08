# ADR 0006: Temporary system proxy assignment

## Status

Accepted

## Context

Users need a way to send desktop HTTP and HTTPS traffic through a configured inbound. Changing operating-system proxy settings mutates user-owned state, so the application must preserve and restore the settings it found before applying its proxy.

## Decision

Add a platform-neutral `inbound/proxy/systemproxy.Controller` with native adapters. The UI service owns one controller, captures the original settings on its first assignment, allows the selected inbound to change while retaining that baseline, and restores the baseline when the user clears the selection, stops that inbound, or the service closes. A wildcard listener address maps to loopback for local desktop proxy clients.

The Windows adapter updates the current user's Internet Settings and notifies WinINet. The macOS adapter uses `networksetup` for network services. The Linux adapter uses GNOME `gsettings`; other Linux desktop environments may not expose compatible settings and report an error.

## Consequences

- System proxy access stays outside the routing core and is replaceable by platform implementations.
- Normal application shutdown restores the prior proxy configuration before inbound listeners close.
- Abrupt process termination cannot guarantee restoration; Windows, macOS, and desktop settings do not provide a cross-platform transactional cleanup mechanism.
- The Linux implementation depends on a running GNOME-compatible settings service. macOS changes may require system authorization depending on network service permissions.
