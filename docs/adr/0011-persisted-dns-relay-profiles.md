# ADR 0011: Persisted DNS relay profiles

## Status

Accepted

## Context

Inbound profiles need an optional DNS relay assignment, and DNS relay definitions must be configurable independently from inbound and outbound settings. DNS forwarding runtime is not yet part of the application.

## Decision

Add a DNS tab to Network configuration. Persist multiple named DNS relay profiles in webview local storage. Each profile has an enabled state and one or more upstream entries; each upstream stores an integer priority, an outbound ID (including `DefaultRoute`), and a `host:port` or `[IPv6]:port` endpoint. Higher priority values appear first. Inbound profiles store an optional DNS profile ID; leaving the selector empty means system-default DNS behavior.

These records are configuration only. This change does not resolve DNS, listen on a DNS port, or forward DNS queries. Future runtime work must validate that referenced profiles and outbounds are enabled and define retry/failover behavior for ordered upstreams.

## Consequences

- Multiple DNS relay profiles can be created, edited, enabled, disabled, and removed.
- Inbound configuration can select a profile or leave DNS unassigned.
- DNS settings are persisted without secrets; runtime behavior is deferred.
