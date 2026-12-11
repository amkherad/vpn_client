# ADR 0020: SSH packet tunnel and TCP stream bridge

## Status

Accepted

## Context

The TUN inbound handles complete IPv4 and IPv6 packets through `routing/packet`; it must not be represented as `net.Conn`. Existing SSH outbound connections expose TCP streams through `Pool.Dial`, while OpenSSH can also carry Layer-3 packets through the `tun@openssh.com` channel when the server permits tunnel forwarding.

## Decision

Keep the packet and stream contracts separate and provide two packet outbound adapters:

- `outbound/ssh.PacketOutbound` opens an OpenSSH point-to-point tunnel channel and carries framed IPv4/IPv6 datagrams. It uses the existing SSH pool, reconnects the tunnel channel after failure, and continues to use the pool health checks and healthy-transport selection. The server must enable `PermitTunnel point-to-point` and configure the remote tunnel interface, routing, and forwarding.
- `routing/packet/streambridge.Bridge` terminates TCP flows in a gVisor userspace TCP/IP stack and dials each destination through any `routing.StreamOutbound`, including the SSH pool. It returns generated TCP packets through the packet router's writer. Other protocols are rejected by this adapter and require a packet-capable outbound.

Callers select the packet outbound through the existing packet route selector. This keeps route selection independent of SSH and allows native packet transport for a TUN route while using the TCP bridge with a stream-only outbound.

## Consequences

- Native SSH tunnel mode supports complete IPv4 and IPv6 packets, including TCP, UDP, and other IP protocols handled by the remote tunnel setup.
- The bridge reuses stream outbounds for TCP only. It does not synthesize UDP or other protocols.
- OpenSSH server tunnel permissions and remote routing are prerequisites for native mode.
- The UI owns TUN packet-router startup and shutdown separately from HTTP listeners. Stream outbounds are adapted through the TCP bridge; packet-capable protocols continue to require a packet outbound.
- TUN route selection can match IP/CIDR filters from packet metadata. Domain filters need DNS-to-IP tracking, which is outside this milestone.
- The packet router's outbound registry must assign distinct IDs to native and bridge adapters when both are configured.
