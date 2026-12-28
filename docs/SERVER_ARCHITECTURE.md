# Server Architecture

This document captures expensive architectural decisions for the FileTransfer Server: layers, dependencies, execution model, module boundaries, and extensibility constraints.

Implementation details are intentionally omitted — they emerge from code and tests.

---

## Layers and Dependency Direction

`A --> B` means "A knows about B and may call it".

```mermaid
graph TD
    APP["app — orchestrator<br/>Server, ConnectionManager,<br/>PeerRegistry, RendezvousManager,<br/>RelayManager, HeartbeatManager"]
    DOMAIN["domain — pure state machines<br/>ConnectionFsm, PeerPresenceFsm,<br/>RendezvousFsm, RelayPipeFsm"]
    PROTOCOL["protocol<br/>FrameCodec, message structs,<br/>control and relay-data framing"]
    TRANSPORT["transport<br/>ITlsConnection, TcpTlsServer,<br/>TlsConnection"]
    INFRA["infra — wrappers over the outside world<br/>crypto (libsodium),<br/>configuration, logging,<br/>timers, IClock, RNG"]

    APP --> DOMAIN
    APP --> PROTOCOL
    APP --> TRANSPORT
    APP --> INFRA
    DOMAIN --> INFRA
    PROTOCOL --> INFRA
    TRANSPORT --> INFRA
```

### Responsibilities

| Layer | Responsible for |
|---|---|
| `infra` | Wrappers over libsodium, RNG, clock, configuration, and logging. Provides cryptographic verification and operational dependencies. |
| `transport` | Accepting TCP connections, TLS 1.3 handshake, encrypted byte streams, asynchronous reads and writes, connection closure. |
| `protocol` | Outer frame encoding/decoding, control message structures, relay-data frame structures, protocol versioning and structural validation. |
| `domain` | Pure state machines and business rules: registration lifecycle, presence, rendezvous, pipe lifecycle, concurrency rules. |
| `app` | Orchestration: owns managers, executes FSM effects, connects transport events to protocol and domain logic. |


---

## Execution Model

**Single network event loop** (standalone Asio) owns all server connections, managers, runtime state, and FSMs.

- All connection state, peer registrations, rendezvous requests, relay pipes, and forwarding queues are accessed on the network event loop.
- Asynchronous operations are used for accept, TLS handshake, reads, and writes.
- No blocking socket reads or writes.
- No separate thread is required for each client or relay pipe.
- Timers for heartbeat, rendezvous expiration, and connection timeouts run through the event loop.

The initial implementation should use one event-loop thread. This avoids synchronization between managers and simplifies ownership of connection and relay state.

If CPU-heavy work or blocking operations become a measured bottleneck, they may be moved to a worker pool. Results must be posted back to the network event loop before modifying server state.

**Configuration and logging** must not block the network event loop with slow file or console operations. Their implementation may use buffered or asynchronous output where necessary.


---

## FSMs Are Pure Functions

State machines describe lifecycle and transition rules. They do not perform I/O or modify external resources.

The exact FSM set may evolve during implementation, but the following responsibilities must remain separate:

| FSM | Owns |
|---|---|
| `ConnectionFsm` | Connection lifecycle: accepted, TLS handshake, authenticated/registered, closing, closed. |
| `PeerPresenceFsm` | Peer registration and liveness state, including heartbeat timeout. |
| `RendezvousFsm` | Request lifecycle: pending, accepted, rejected, cancelled, expired. |
| `RelayPipeFsm` | Pipe lifecycle: created, opened, closing, closed. |

FSMs follow the project convention:

```cpp
std::pair<State, std::vector<Effect>> handle(State s, Event e);
```

- No sockets, TLS streams, database, timers, or filesystem operations inside an FSM.
- No direct calls to another manager.
- State transitions produce effects for `app` to execute.
- Timeouts are represented as events delivered by the application layer.
- Cryptographic verification is performed outside pure FSMs; its result is supplied as an event or validated input.

This keeps transition logic deterministic and independently testable.

---

## Orchestrator (`app`)

`app` contains managers with narrow responsibilities. Managers do not own each other's internal state and do not call each other directly. They communicate through the server `EventBus`.

```mermaid
graph TD
    subgraph APP["app"]
        EB["EventBus"]
        CM["ConnectionManager"]
        PR["PeerRegistry"]
        HM["HeartbeatManager"]
        RM["RendezvousManager"]
        RLM["RelayManager"]
    end

    CM -->|publish/subscribe| EB
    PR -->|publish/subscribe| EB
    HM -->|publish/subscribe| EB
    RM -->|publish/subscribe| EB
    RLM -->|publish/subscribe| EB
```

### Manager Responsibilities

| Manager | Owns | Executes effects |
|---|---|---|
| `ConnectionManager` | Accepted connections, TLS connection lifecycle, connection-to-client context | Accepts connections, starts TLS handshakes, reads and writes frames, handles disconnects, publishes connection events. |
| `PeerRegistry` | Active `PeerId` registrations and connection bindings | Validates registration results, enforces one active connection per `PeerId`, adds/removes registrations, publishes presence events. |
| `HeartbeatManager` | Heartbeat scheduling and liveness deadlines | Sends `RELAY_PING`, processes `RELAY_PONG` events, detects dead connections and initiates cleanup. |
| `RendezvousManager` | Pending rendezvous requests and their expiration | Routes requests to registered peers, handles accept/reject/cancel, enforces busy policy, publishes pipe-creation requests. |
| `RelayManager` | Active relay pipes, endpoint associations, forwarding queues | Creates and closes pipes, validates pipe membership, forwards opaque payload bytes, enforces backpressure and resource limits. |

`Server` is the composition root. It constructs dependencies, configures managers, starts listeners, and coordinates graceful shutdown. It does not contain registration, rendezvous, or relay business logic.

### Important Ownership Rules

- `ConnectionManager` owns connection objects and their TLS streams.
- `PeerRegistry` stores associations between `PeerId` and connection identifiers. It does not own the connection objects.
- `RendezvousManager` stores pending request state. It does not own peer connections or relay pipes.
- `RelayManager` stores pipe state and forwarding queues. It refers to endpoints through connection identifiers, not raw ownership of connection objects.
- Connection closure is a lifecycle event. All managers holding state associated with that connection must release it.
- A manager must not keep an unvalidated client-supplied `PeerId` as an authenticated identity. The source identity is derived from the connection's successful registration.

### Data Flow: Successful Registration

```text
TlsConnection::async_handshake()
    → ConnectionManager
    → TLS connection established

TlsConnection::async_read()
    → vector<uint8_t>
    → FrameCodec::decode()
    → protocol::Register

ConnectionManager
    → validates message structure
    → requests registration authentication

Registration verification
    → PeerId/public-key binding
    → Ed25519 signature verification
    → nonce replay check

PeerRegistry
    → checks registration uniqueness
    → binds PeerId to connection ID
    → publishes PeerRegistered

ConnectionManager
    → sends REGISTER_OK
```

The exact division between registration verification and registry state management is an implementation detail. Cryptographic validation and registration ownership must remain separate responsibilities.

### Data Flow: Rendezvous and Pipe Creation

```text
Peer A
    → RENDEZVOUS_REQUEST{peer_id_B, session_nonce}

ConnectionManager
    → FrameCodec::decode()
    → protocol::RendezvousRequest
    → publishes request event

RendezvousManager
    → derives PeerId_A from registered connection
    → looks up PeerId_B in PeerRegistry
    → checks busy policy and request limits
    → creates pending request
    → sends RENDEZVOUS_MATCH to Peer B

Peer B
    → explicit accept

RendezvousManager
    → validates response and request correlation
    → publishes pipe creation request

RelayManager
    → allocates pipe ID
    → binds both registered connections
    → sends PIPE_OPEN to both peers
    → enables forwarding
```

The server does not open a pipe before receiving a valid acceptance from the target peer.

### Data Flow: Relay Payload

```text
Peer A TLS connection
    → FrameCodec::decode()
    → PIPE_DATA{pipe_id, payload}

ConnectionManager
    → identifies sending connection
    → publishes relay-data event

RelayManager
    → validates pipe membership
    → selects opposite endpoint
    → checks destination queue limits
    → queues payload for Peer B

ConnectionManager
    → writes framed relay data to Peer B TLS connection
```

---

## Interfaces Between Layers

### Boundary-critical interfaces

- **transport:** `ITlsConnection` (asynchronous TLS-protected byte stream), `ITlsServer` (accepting incoming connections).
- **protocol:** `FrameCodec` is a concrete class. It is a deterministic encoder/decoder and has no substitution scenario.
- **infra:** `ICrypto`, `IRandomSource`, `IClock`, `ILogger`, and configuration access where tests or alternate implementations require them.
- **app:** `EventBus` (communication between managers).

The exact interface names and signatures may change during implementation. The boundaries must remain stable.

### Transport Boundary

The transport layer provides an ordered byte stream over TLS 1.3.

It is responsible for:

- TCP accept and connection setup;
- TLS handshake;
- certificate and key configuration on the server side;
- asynchronous byte reads and writes;
- connection shutdown and error reporting.

It is not responsible for:

- `REGISTER` validation;
- PeerId lookup;
- heartbeat policy;
- rendezvous;
- relay pipe routing;
- relay framing semantics.

### Protocol Boundary

The protocol layer is responsible for:

- outer frame encoding and decoding;
- control message structures;
- relay-data message structures;
- frame version and type validation;
- maximum frame-length checks;
- structural validation before application processing.

It must not own connection state or make authorization decisions that depend on registered peer identity.

### Crypto Boundary

The crypto wrapper provides the primitives needed by server logic:

- SHA-256 for PeerId/public-key binding;
- Ed25519 signature verification;
- secure random generation where required.

The server does not need client private keys and must never receive or store them.

TLS cryptography is provided by OpenSSL through the transport implementation. Application-level Ed25519 verification is separate from TLS.

---

## Connection and Resource Ownership

The server handles untrusted network input and potentially slow clients. Resource ownership and limits are architectural requirements, not optional optimizations.

- Every accepted connection has a bounded input frame size and bounded outbound queue.
- Every registered peer is associated with exactly one active connection.
- Every pending rendezvous request has a finite lifetime.
- Every relay pipe has exactly two registered endpoints.
- Every relay direction has bounded buffering.
- A connection cannot send data through a pipe unless it is one of that pipe's endpoints.
- Closing a connection invalidates its registration and all associated rendezvous and relay state.
- No runtime state survives a server process restart.

### Backpressure

Relay forwarding must not create unbounded queues.

When the destination cannot accept more data, the relay implementation applies a deterministic bounded policy. The policy may pause reads from the source or close an over-limit pipe, but it must preserve memory limits and be covered by tests.

The transport layer reports write completion and errors. The relay manager owns the policy for forwarding queues and pipe closure.

### Cleanup

Connection cleanup is coordinated by `app`:

1. ConnectionManager detects disconnect or fatal transport error.
2. The connection is marked unavailable.
3. PeerRegistry removes its registration, if present.
4. RendezvousManager cancels pending requests involving that peer.
5. RelayManager closes associated pipes and releases buffers.
6. Remaining peers are notified when possible.

Cleanup must be idempotent. Multiple failure notifications for the same connection must not release resources twice or leave stale registrations.

