# ADR 0021: Destination-filtered route selection

## Status

Accepted

## Context

Routes previously selected one outbound for an inbound. Domain and IP/CIDR routing need to inspect each destination while keeping policies independent of inbound protocol handling and outbound transports. Route filter types will grow over time, so the routing core should not accumulate transport-specific checks.

## Decision

Persist routes with an inbound scope, outbound ID, priority, enabled state, and a list of typed destination filters. The routing rules package compiles filter descriptions through an extensible `Compiler` interface into `DestinationFilter` predicates. The stream router continues to pass only `RouteContext` and resolves the resulting outbound ID through its registry.

The initial filters are:

- `domain`: case-insensitive IDNA hostname match, including subdomains; a leading `*.` matches subdomains only.
- `ip_cidr`: IP address or CIDR match, plus trailing IPv4 wildcard shorthand such as `192.168.*` (equivalent to `192.168.0.0/16`). Literal destinations are matched directly; domain destinations are resolved with the injected/default resolver.

Filters on one route are alternatives (OR); an empty filter list matches every destination. Enabled matching routes are evaluated from highest priority to lowest, preserving configuration order for ties. If nothing matches, routing uses the Default Gateway outbound. The UI allows multiple routes to share inbound and outbound when their filter sets differ; priority alone does not make a duplicate route unique.

Filter syntax is validated before configuration is saved. At runtime, invalid persisted filters and errors while evaluating a filter are logged and skipped, allowing other filters and lower-priority routes to be considered. A route with configured filters but no successfully compiled filters is skipped rather than becoming an unintended catch-all.

The HTTP proxy runtime supplies the full route set to the stream router and registers each referenced outbound behind the existing outbound interface. The selector and filter package do not import HTTP, SSH, or other protocol implementation packages.

## Consequences

- New filter types can be added behind the filter compiler without changing inbound or outbound plugins.
- IP/CIDR rules that receive domain destinations depend on name resolution during route selection.
- Static UI state cannot reliably gray every lower-priority route because arbitrary filter overlap is evaluated against each connection; enabled routes are displayed as priority candidates, and actual selection is recorded in traffic details.
- Packet routing remains separate and does not yet consume this stream route selector.
