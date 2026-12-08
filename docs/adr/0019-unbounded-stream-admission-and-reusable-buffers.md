# ADR 0019: Unbounded stream admission and reusable relay buffers

## Status

Accepted

## Context

The stream router's fixed per-inbound session cap can reject ordinary bursts of HTTP CONNECT traffic even when the operating system and selected outbound can handle more sessions. Each active stream also needs two bounded copy buffers, and allocating fresh buffers for every relay direction creates avoidable allocation churn.

## Decision

`RouterConfig.MaxConnections` is an optional admission limit. Zero means no router-level connection cap; a positive value retains bounded admission for deployments that need it. The HTTP proxy runtime leaves this setting at zero.

Stream relays borrow their copy buffers from a shared `sync.Pool` and return reusable buffers when each copy direction ends. The pool may discard buffers at any time and is only an allocation optimization; relay correctness does not depend on retained buffers.

## Consequences

- The router no longer rejects connections solely because a built-in fixed ceiling was reached.
- Hosts with constrained resources can configure an explicit positive limit.
- Unlimited admission does not make resource use unlimited-safe: every live stream still consumes sockets, goroutines, outbound resources, and buffer memory.
- Buffer pooling reduces repeated allocations while retaining bounded per-connection copying; it does not buffer an entire stream.
