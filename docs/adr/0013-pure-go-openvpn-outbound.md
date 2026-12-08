# ADR 0013: Pure-Go OpenVPN outbound

- Status: Accepted
- Date: 2026-12-08

## Context

The application needs an OpenVPN outbound for the existing stream and packet routing boundaries. OpenVPN's system clients and common bindings depend on external executables, CGo, or native libraries, which would conflict with the single-binary distribution goal.

## Decision

Implement `outbound/openvpn` with the pure-Go `github.com/n0madic/go-openvpn` client and the existing WireGuard userspace gVisor stack. Load standard `.ovpn` profiles through a native file picker so relative certificate and key paths resolve from the profile directory. Route stream dials through the user-space stack and expose raw packet processing through `routing/packet.Outbound`. Keep the OpenVPN connection and all authentication values in memory; persist only the profile path and non-secret UI metadata.

Support modern OpenVPN 2.6+ TLS client profiles using UDP or TCP, TLS control-channel protection (`tls-crypt`, `tls-crypt-v2`, or `tls-auth`), certificate authentication, optional username/password authentication, AEAD ciphers, and automatic reconnect. Reject TAP, compression, static-key-only, and CBC-only profiles instead of silently pretending they work. Require normal certificate-chain and server-identity verification.

The outbound must not create a host TUN device or change system routes. This keeps packet transport and OS interface setup separate and avoids requiring a platform driver. The implementation must compile with CGo disabled; Wails' platform runtime remains the existing application platform dependency.

## Consequences

- OpenVPN-backed HTTP CONNECT connections can use the tunnel on supported desktop platforms without a separate OpenVPN install or added OpenVPN DLL.
- The upstream Go client is distributed under MPL-2.0; packaged releases must preserve its license notice and applicable source availability.
- The userspace resolver uses DNS servers pushed by the VPN profile. A profile without pushed DNS can use an optional list of DNS server IP overrides in the outbound settings.
- The OpenVPN client uses no CGo. The Go executable includes the protocol implementation and user-space TCP/IP stack.
- A selected profile path is saved so the profile and referenced sidecar files can be loaded again. Username and password fields are never written to browser storage and must be entered again after an application restart when required.
- Unsupported legacy profile features fail with a profile parsing error and are reported in the outbound status/logs.
- OpenVPN implements the packet outbound interface, but the TUN inbound's UI lifecycle still needs to be connected to the packet router before a saved TUN inbound can start system-wide forwarding.
