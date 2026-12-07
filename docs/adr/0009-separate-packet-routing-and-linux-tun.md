# ADR 0009: Separate packet routing and Linux TUN inbound

## Status

Accepted

## Context

Linux TUN supplies complete Layer-3 IP packets. The current router and SSH outbound operate on TCP `net.Conn` streams. Treating packets as streams would corrupt both abstractions, and SSH local/remote TCP forwarding does not transport arbitrary IP packets.

## Decision

Keep the stream router unchanged. Add `routing/packet` with packet inbound/outbound contracts and its own bounded worker router, plus `inbound/tun` using `github.com/songgao/water` on Linux. Configure interface MTU, IPv4/IPv6 addresses, explicit routes, and transport endpoint bypass routes through the Linux `ip` utility. Require excluded endpoint IPs whenever a default route is installed.

Do not adapt the stream-only SSH pool into a packet outbound. System-wide packet egress requires a packet-capable remote transport/protocol or a separately designed IP-to-stream stack.

## Consequences

- Packet interfaces remain distinct from `net.Conn`; stream routing is unaffected.
- Linux setup requires TUN support, the `ip` utility, and permission to create interfaces and modify routes (typically root or `CAP_NET_ADMIN`).
- IPv4 and IPv6 packets can enter and leave the TUN device, but no current outbound provides internet egress through the packet router.
- The caller must supply the IP addresses of every remote transport endpoint to bypass the TUN routes, including all resolved addresses when a hostname has multiple records.
- Windows and macOS device/configuration adapters remain future work.
