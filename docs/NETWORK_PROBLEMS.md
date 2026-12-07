# LAN Network Problems and Handling Strategies

## 1. Scope and Purpose

**Scope:** direct communication between FileTransfer peers over a local area network (LAN).

**Purpose:** identify network conditions that can prevent peer discovery, TCP connection establishment, or an active transfer from continuing, and describe how the application should handle them.

This document covers LAN behavior only. Internet relay operation is specified separately in `SPECIFICATION.md`. NAT traversal and UDP hole punching are not part of the LAN design described here.

The current v1 LAN path is:

- UDP broadcast for peer discovery.
- Direct TCP for the peer-to-peer byte stream.
- The authenticated Noise session and file-transfer protocol run over that byte stream.

The application selects the connection path. Users should not need to choose TCP or UDP themselves.

## 2. Multiple Network Interfaces

### Problem

A computer may have several active interfaces, such as Ethernet, Wi-Fi, VPN, and virtual adapters. Each may have its own addresses and routes.

Choosing the first address returned by the operating system, or using only the default interface, can cause FileTransfer to advertise an unusable address, send discovery traffic through the wrong interface, or bind its TCP listener to an unsuitable address.

### Handling

- Enumerate active interfaces and their assigned addresses through the platform abstraction.
- Distinguish loopback, physical, VPN, and virtual interfaces.
- Send LAN discovery on eligible LAN interfaces rather than assuming there is only one.
- Advertise only endpoints that are meaningful for direct LAN connectivity.
- Bind/listen on an address appropriate for the intended reachability; do not assume that binding to one interface makes the service reachable through every interface.
- Observe interface/address changes, refresh local endpoints, and repeat discovery when appropriate.
- Represent endpoints structurally: address family, address, port, and interface scope where required.

Do not assume that a host has exactly one LAN address or one active network interface.

## 3. UDP Broadcast Is Unavailable or Filtered

### Problem

The v1 discovery mechanism uses UDP broadcast. Broadcast traffic is normally limited to its local subnet and may be filtered by an access point, router, switch, host firewall, VPN, or network policy.

A common example is Wi-Fi client isolation. Depending on the access point's implementation and configuration, it may block broadcast discovery, direct unicast traffic between wireless clients, or both.

Consequently, a peer may not appear in the Nearby list even though the devices have some form of IP connectivity.

### Handling

- Treat UDP broadcast discovery as best-effort, not as proof of peer reachability.
- Repeat discovery announcements at a controlled interval; avoid excessive traffic.
- Do not interpret the absence of a discovery packet as proof that the peer is offline.
- Support connecting to a known IP address and TCP port independently of automatic discovery.
- Report that automatic discovery did not find the peer, rather than reporting that the peer is definitely unreachable.
- Keep discovery observations separate from authenticated identity and trust state.

A failed broadcast discovery attempt does not, by itself, establish whether direct TCP is possible. Test the known TCP endpoint separately when one is available.

### Limitation

If the network blocks all discovery methods and the remote endpoint is unknown, the application cannot discover that peer automatically. A known endpoint, manual address entry, or a change to the network configuration is required.

If client isolation or another network policy also blocks unicast traffic between the devices, knowing the remote IP address will not make a direct TCP connection possible.

## 4. Different Subnets and VLANs

### Problem

Peers may be connected to the same physical network infrastructure but placed in different IP subnets, guest networks, or VLANs. Broadcast traffic is generally confined to its subnet, and routing or access-control rules may prohibit traffic between segments.

### Handling

- Do not assume that all devices considered part of the same organization or physical LAN are in the same IP subnet.
- Do not use the absence of a broadcast response as proof that a peer is unreachable.
- If the remote endpoint is known, attempt TCP connectivity independently of discovery.
- Distinguish connection timeout, explicit connection refusal, and no-route errors where the operating system provides enough information.
- Report the result as a connectivity failure, not as an identity or protocol failure.

If there is no route or an ACL blocks the connection, the application cannot create a direct path by itself.

## 5. Firewall Blocks UDP or TCP

### Problem

The host firewall may block UDP discovery, the incoming TCP listening port, or both. Discovery may therefore succeed while the TCP connection required for file transfer fails. Rules may also depend on the network profile or local security policy.

### Handling

- Treat UDP discovery and TCP transfer as separate operations with separate outcomes.
- Handle socket bind/listen errors separately from remote connect errors.
- Use finite connection and operation timeouts.
- Preserve the native operating-system error for diagnostics while exposing a normalized error category to higher layers.
- Document the required firewall permissions for supported operating systems.
- Do not retry indefinitely when a connection attempt has clearly failed.

A successful discovery packet does not prove that the TCP listening port is reachable.

## 6. TCP Port Is Occupied or the Listener Fails to Start

### Problem

The configured TCP port may already be in use. Binding or listening may also fail because of permissions, an invalid local address, or operating-system-specific socket behavior.

A faulty implementation might continue advertising an endpoint even though no TCP listener is accepting connections there.

### Handling

- Handle bind/listen failures explicitly.
- Do not advertise the TCP endpoint as available until the listener has successfully started.
- If dynamic port selection is supported by the application configuration, select an available port and advertise the actual bound port.
- If the listener cannot start, report the failure to the application layer and do not present the peer as connectable through that endpoint.

## 7. UDP Packet Loss, Duplicates, and Delays

### Problem

UDP does not guarantee delivery, ordering, or duplicate suppression. A discovery announcement may be lost because of wireless interference, network load, a full receive buffer, or temporary interface unavailability. A one-time announcement can therefore be missed.

### Handling

- Repeat discovery announcements at a controlled interval.
- Deduplicate observations using the stable peer identity and the discovery message's sequence/freshness information.
- Update the last-seen observation for an existing peer instead of creating a new peer for every packet.
- Do not let a repeated discovery packet reset the peer's trust state.
- Apply the discovery rate limits and packet-validation rules defined by the protocol specification.
- Keep discovery datagrams small and do not use UDP discovery to carry file data.

Discovery packets are untrusted input until their structure and cryptographic signature have been validated.

## 8. Partial TCP Reads and Writes

### Problem

TCP provides an ordered byte stream, not application message boundaries. A read may return only part of a frame header, part of its payload, or bytes spanning multiple frames. A write may accept only part of the supplied buffer.

### Handling

- Use the framing defined by `PROTOCOL.md`; do not assume that one socket operation corresponds to one protocol frame.
- The transport implementation must report the number of bytes actually read or written and surface errors explicitly.
- Continue partial writes until the complete buffer has been written or an error/cancellation occurs.
- The protocol framing layer must accumulate enough bytes to decode a complete frame.
- Validate the declared frame length before allocating or processing the payload.
- Enforce the frame-size limits defined by the protocol.
- Handle EOF or a transport error in the middle of a frame as a broken connection.
- Follow the non-blocking network event-loop model defined in `ARCHITECTURE.md`; do not introduce blocking reads into the network thread.

## 9. TCP Connection Is Lost During a Transfer

### Problem

A TCP connection may be lost because Wi-Fi or Ethernet disconnects, the peer application exits, the computer sleeps, the network path changes, or an intermediate device drops the connection. The failure may not be detected immediately.

### Handling

- Use bounded timeouts for connection establishment and network operations.
- Use the session-level `PING` / `PONG` liveness mechanism defined in `PROTOCOL.md`; TCP keepalive alone is not an application-level liveness guarantee.
- Treat EOF and socket errors as normal session-failure events, not as unexpected process-terminating conditions.
- Close the failed transport and let the session state machine report the appropriate close reason.
- Preserve transfer state according to the checkpoint policy in `PROTOCOL.md` and `STORAGE.md`.
- After a new authenticated session is established, use the defined `RESUME_REQUEST` / `RESUME_ACCEPT` flow to reconcile the transfer offset and continue where possible.
- Bound reconnection attempts and use backoff rather than retrying continuously.

The resume guarantee is governed by the persisted checkpoint, not merely by bytes that were sent or acknowledged in memory. The protocol's checkpoint persistence policy determines the maximum progress that may need to be retransmitted after an abrupt process or power failure.

## 10. Network Changes While the Application Is Running

### Problem

The user may switch from Wi-Fi to Ethernet, move between access points, disable a VPN, or wake a laptop from sleep. Addresses and routes may change, and a previously discovered endpoint may become stale.

An established TCP connection cannot be assumed to migrate automatically to a different interface or network path.

### Handling

- Observe interface and address changes through the platform abstraction.
- Refresh local endpoints and mark previously observed remote endpoints as potentially stale.
- Repeat LAN discovery after a significant network-state change.
- Treat an existing TCP connection as lost when its path no longer works; do not assume that the socket has migrated.
- Report the connection loss to the application layer so it can establish a new connection and resume the transfer using the protocol's existing resume mechanism.

A network change may require a new transport connection. It must not create a new peer identity or duplicate the logical transfer.

## 11. IPv4 and IPv6

### Problem

Hosts may have IPv4, IPv6, or both. The v1 LAN discovery mechanism specified in `SPECIFICATION.md` is UDP broadcast, which is an IPv4 mechanism. An IPv4 broadcast does not discover IPv6-only endpoints.

IPv6 link-local addresses also require an interface scope identifier. A hostname may resolve to multiple addresses, and the first result is not necessarily reachable.

### Handling

- Keep endpoints structured rather than representing them only as unqualified address strings.
- Make the supported address families explicit for each release. Do not imply IPv6 LAN discovery support unless it is implemented and tested.
- If IPv6 is added, handle link-local scope identifiers and define an IPv6 discovery mechanism separately; do not treat IPv4 broadcast as an IPv6 solution.
- When resolving a hostname, consider all relevant returned addresses rather than relying unconditionally on the first one.

IPv6 support beyond the currently specified v1 broadcast-based LAN path is a separate implementation decision.

## 12. Multiple Application Instances on One Host

### Problem

Two application instances may attempt to bind the same TCP or UDP port, publish competing discovery announcements, or contend for local resources. An IP address identifies a host/interface endpoint, not a unique application instance or cryptographic peer identity.

### Handling

- Define whether multiple instances per host are supported.
- If they are supported, define how listeners and ports are allocated and how each instance advertises its endpoint.
- Keep cryptographic peer identity distinct from the current network endpoint.
- Report port conflicts explicitly rather than silently advertising an unusable endpoint.

The exact multi-instance policy must be decided by the application; it is not implied by the transport abstraction.

## 13. Windows and Linux Differences

### Problem

Socket APIs, error codes, firewall behavior, bind semantics, socket options, and interface-change notifications differ between operating systems. Behavior verified on one platform may not be identical on another.

### Handling

- Isolate platform-specific socket and interface operations behind the transport/platform abstraction.
- Normalize errors into application-level categories while retaining the native error code for diagnostics.
- Set required socket options explicitly instead of relying on platform defaults.
- Verify bind/listen, UDP broadcast, connection closure, and interface-change handling on every supported operating system.

## 14. What the Application Cannot Guarantee

Even a correct implementation cannot guarantee a direct connection under every LAN configuration. The application cannot independently:

- bypass Wi-Fi client isolation when it blocks peer-to-peer traffic;
- bypass an ACL that prohibits communication between VLANs or subnets;
- open a firewall port without the required permissions and policy approval;
- create a route between isolated network segments;
- discover an unknown peer when all applicable discovery mechanisms are blocked and its endpoint is unknown;
- preserve an established TCP connection after the underlying network path has been lost.

In these cases, the application should stop attempts within a reasonable time and report the failure clearly. If another permitted LAN endpoint exists, it may be tried. Otherwise, the network configuration must change or the endpoint must be provided through another channel.

The Internet relay path defined in `SPECIFICATION.md` is a separate connection path, not a mechanism that makes a blocked direct LAN connection succeed.

## 15. Separate the Three Stages

LAN operation must treat the following as independent stages:

1. **Peer discovery** — obtain an observation of a candidate peer and its advertised endpoint.
2. **Transport connection** — establish a TCP byte stream to that endpoint.
3. **Authenticated session** — complete the Noise handshake and verify the peer identity binding defined by `SPECIFICATION.md`.

Success at one stage does not guarantee success at the next. In particular:

- A peer can be discovered while its TCP port is unreachable.
- A TCP connection can be established while the Noise handshake or identity verification fails.
- An authenticated session can later be lost because the network path fails.

The application must not conflate “not discovered”, “not reachable”, and “not authenticated”.
