# ADR 0007: Group traffic by identifier and configure history capacity

## Status

Accepted

## Context

Showing every stream session as a separate top-level row makes repeated connections to the same host difficult to scan. Traffic retention also needs an explicit limit that can be tuned independently of the relay's temporary I/O copy buffer.

## Decision

Each `ConnectionSnapshot` exposes an identifier alongside its traffic type. For stream proxy sessions, the identifier defaults to the normalized destination host; an inbound may provide the `traffic_identifier` metadata tag to override it. The monitor groups records by the pair of type and identifier, orders groups by their most recent activity, and opens a detail page listing each retained session in that group.

The UI exposes a traffic history capacity setting, defaulting to 2,000 connection snapshots and bounded between 100 and 10,000. The setting controls how many in-memory records are retained and is persisted in webview local storage. Eviction removes the least recently updated session. This is separate from `RouterConfig.CopyBufferSize`, which controls the temporary byte buffer used by each stream relay direction.

## Consequences

- Repeated connections to one host occupy one row while preserving per-session details.
- Traffic history remains bounded and configurable without changing stream forwarding behavior.
- History remains in memory and is lost when the application exits.
- Future inbound types can supply a type-specific identifier while sharing the grouping UI.
