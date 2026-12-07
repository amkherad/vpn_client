# ADR 0008: Pooled SSH stream outbound

## Status

Accepted

## Context

Long lived SSH forwarding transports can stop making progress without promptly reporting failure. A single transport also serializes health and availability around one failure point. The routing core already provides a transport-neutral `StreamOutbound` contract and must not acquire SSH-specific behavior.

## Decision

Implement SSH TCP forwarding in `outbound/ssh` as a `routing.StreamOutbound`. Each configured outbound owns 1–10 independent SSH clients (default 1), chooses the least-active healthy client for each TCP destination, and issues a reply-requested OpenSSH keepalive at the configured interval (minimum 500ms). A failed or unanswered health check closes and removes that client; the supervisor attempts to restore the configured pool size.

Verify server host keys using the user's OpenSSH `~/.ssh/known_hosts`. Accept passwords, pasted private keys, private key files, or signers from the local SSH agent through transient UI service calls. Persist only non-secret connection settings in browser storage; never log authentication data. The UI service owns SSH pool lifecycle, while per-inbound router adapters delegate dials without owning or closing the shared pools.

## Consequences

- Multiple destinations can use separate SSH transports concurrently, reducing the impact of a stuck transport.
- The router remains independent of SSH packages and protocol details.
- A host key must already be trusted in `known_hosts`; there is no insecure fallback or automatic trust-on-first-use.
- SSH pools are process-local; users must re-enter credentials after restarting the application.
- Health detection latency is bounded by the configured interval and half-interval reply timeout, followed by a reconnect attempt.
