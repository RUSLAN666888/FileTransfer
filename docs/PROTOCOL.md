# Protocol Specification

## Session Model

A single session between two peers. Within a session, both sides can simultaneously act as sender and receiver. Each transfer is independent and has a direction (send / recv from the local peer's perspective).

At most one active transfer per direction per session (maximum 2 concurrent). The rest are queued. This allows sending and receiving at the same time.

## Framing

Every message (control or data) is carried in a single outer frame:

   `[u8 version][u32 length][ciphertext]`


- **version** — protocol version (currently `1`). Frames with an unknown version are rejected with `ERROR{PROTOCOL_VIOLATION}` and the session is closed.
- **length** — length of the `ciphertext` field in bytes (little-endian), i.e. total frame length minus `1 + 4` header bytes.
- **ciphertext** — a Noise transport message: the AEAD ciphertext plus a 16-byte authentication tag. The nonce counter is maintained and is **never transmitted on the wire**.

The inner plaintext carried inside the Noise transport message is:

- **type** — message type (see the Message Types table).
- **transfer_id** — 0 for session-level messages, `UUIDv7` for transfer-level.
- **payload** — depends on type.

The version byte is not needed for v1 behaviour, but it is reserved now so that future optimizations can be negotiated without breaking older peers.

Noise transport messages are limited to 65535 bytes (ciphertext + tag), which constrains `payload` to at most 65502 bytes after subtracting `type` (1), `transfer_id` (16), and the 16-byte tag.


## Message Types

The table below is the single source of truth for all message types used
by any FSM in this document. `SessionFsm` uses session-level messages
(`transfer_id = 0`); `TransferFsm` uses transfer-level messages
(`transfer_id != 0`); `RelayClientFsm` uses
the relay control messages on the TLS hop, which are outside this frame
format.

| Name | Level | Direction | Payload | Used by |
|---|---|---|---|---|
| `PING` | session | both | — | `SessionFsm` |
| `PONG` | session | both | — | `SessionFsm` |
| `ERROR` | session / transfer | both | code, message | `SessionFsm`, `TransferFsm` |
| `FILE_OFFER` | transfer | S→R | file name, total chunks | `TransferFsm` |
| `FILE_ACCEPT` | transfer | R→S | — | `TransferFsm` |
| `FILE_REJECT` | transfer | R→S | reason | `TransferFsm` |
| `CHUNK` | transfer | S→R | data | `TransferFsm` |
| `CHUNK_ACK` | transfer | R→S | chunk number | `TransferFsm` |
| `PAUSE` | transfer | both | reason | `TransferFsm` |
| `RESUME` | transfer | both | — | `TransferFsm` |
| `CANCEL` | transfer | both | reason | `TransferFsm` |
| `RESUME_REQUEST` | transfer | R→S | file size, chunk_offset | `TransferFsm` |
| `RESUME_ACCEPT` | transfer | S→R | — | `TransferFsm` |
| `RESUME_REJECT` | transfer | S→R | reason | `TransferFsm` |
| `COMPLETE` | transfer | S→R | — | `TransferFsm` |

`RELAY_PING` / `RELAY_PONG` are relay control messages on the TLS hop,
not part of this frame format. They are listed in the Relay State
Machine.

`transfer_id = 0` is used for session-level messages (`PING`, `PONG`, and `ERROR` without a transfer). Any other
message must carry a non-zero `transfer_id`.

## Resumable Transfers

Each transfer checkpoint (stored in the database) is identified by
`transfer_id`:

   ```checkpoint(transfer_id, file_size, chunk_offset)```

`chunk_offset` is the number of the next chunk the receiver expects. It
is the highest contiguous chunk durably written to disk, plus one.

**Resume flow.**

1. On session establishment (or reconnect), the receiver checks its
   database for transfers with a valid checkpoint for this peer and
   sends `RESUME_REQUEST{transfer_id, chunk_offset}`.
2. The sender loads its state for `transfer_id`. If missing, or the
   source file has changed (size), or the source file does not
   exist → `RESUME_REJECT{reason}`. The sender does not attempt to
   detect file changes by hashing: size checking are sufficient for
   v1, and a full-file hash on multi-GiB files would cost minutes.
3. Otherwise the sender seeks to `chunk_offset * CHUNK_SIZE` and
   replies `RESUME_ACCEPT{transfer_id}`, then resumes sending `CHUNK`
   messages from that offset.
4. The receiver writes incoming chunks starting at `chunk_offset` and
   updates the checkpoint.

**Checkpoint write policy.** The receiver updates the in-memory
`chunk_offset` after every successfully written chunk. The database row
is persisted:

- after every 32 chunks, or
- after every 5 seconds, or
- on `PAUSE`, `CANCEL`, `COMPLETE`, and clean session close.

The checkpoint is never written before the corresponding chunk is
durably written to disk, so `chunk_offset` always points to a chunk
boundary that is safe to resume from.

On graceful shutdown (user closes the window), the current in-memory
checkpoint is flushed to the database before the database is closed, so
the next start resumes from the exact position. On a crash (power loss,
process kill), the last persisted checkpoint is used; 

**File integrity.** Each chunk is authenticated by the Noise AEAD. The FSM enforces sequential
chunk numbers: a `CHUNK` whose `chunk_number` is not the next expected
one is `ERROR{PROTOCOL_VIOLATION}`.


## File Transfer Protocol — State Machines

One FSM per `transfer_id`. States and transitions are the same for sender and
receiver; only the messages sent differ. `TransferFsm` is a pure function:
`handle(state, event) -> (new_state, effects)`. Session closes arrive as
`SessionClosing{reason}` (see Session State Machine) and map here to
`CANCELLED` (`UserClosed`) or `FAILED` (any other reason).

## States

| State | Meaning |
|---|---|
| `IDLE` | Created; `FILE_OFFER` not yet sent (S) / `RESUME_REQUEST` not yet received (R). |
| `OFFERED` | `FILE_OFFER` sent (S) or received (R); awaiting accept/reject. |
| `ACTIVE` | Transfer in progress: `CHUNK` / `CHUNK_ACK`. |
| `PAUSED` | Paused locally or by `PAUSE`. |
| `RESUME_PENDING` | `RESUME_REQUEST` sent (R); awaiting accept/reject. |
| `DONE` | Last chunk processed, file complete. |
| `REJECTED` | Receiver rejected `FILE_OFFER`, or sender rejected `RESUME_REQUEST`. |
| `CANCELLED` | Cancelled by either side, or by `SessionClosing{UserClosed}`. |
| `FAILED` | Error: timeout, disk error, `PROTOCOL_VIOLATION`, or `SessionClosing{other}`. |

Terminal: `DONE`, `REJECTED`, `CANCELLED`, `FAILED`. A retry creates a new `transfer_id`.

## Transitions

| State | Event | To | Side | Action |
|---|---|---|---|---|
| `IDLE` | user adds file | `OFFERED` | S | send `FILE_OFFER` |
| `IDLE` | recv `FILE_OFFER{chunks_number}` | `OFFERED` | R | validate path / disk |
| `IDLE` | recv `RESUME_REQUEST` | `ACTIVE` | S | send `RESUME_ACCEPT`, resume from `chunk_offset` |
| `IDLE` | recv `RESUME_REQUEST`, transfer/file missing or changed | `REJECTED` | S | send `RESUME_REJECT{reason}` |
| `OFFERED` | recv `FILE_ACCEPT` | `ACTIVE` | S | start sending `CHUNK` |
| `OFFERED` | recv `FILE_REJECT` | `REJECTED` | S | notify user |
| `OFFERED` | accept | `ACTIVE` | R | send `FILE_ACCEPT`, open `.part` |
| `OFFERED` | reject | `REJECTED` | R | send `FILE_REJECT{reason}` |
| `OFFERED` | timeout (default 30 s) | `FAILED` | both | — |
| `ACTIVE` | recv `CHUNK` | `ACTIVE` | R | write to disk, send `CHUNK_ACK` |
| `ACTIVE` | recv `CHUNK_ACK` | `ACTIVE` | S | update progress |
| `ACTIVE` | recv `PAUSE` / user pause | `PAUSED` | both | stop; on user pause also send `PAUSE` |
| `ACTIVE` | recv `CANCEL` / user cancel | `CANCELLED` | both | on user cancel also send `CANCEL`; R: keep `.part` + checkpoint |
| `ACTIVE` | last `CHUNK_ACK` received | `DONE` | S | send `COMPLETE` |
| `ACTIVE` | last `CHUNK` written | `DONE` | R | rename `.part` |
| `ACTIVE` | recv `ERROR` | `FAILED` | both | if `PROTOCOL_VIOLATION`, also emit `CloseSession`; R: keep `.part` + checkpoint |
| `ACTIVE` | recv `SessionClosing{UserClosed}` | `CANCELLED` | both | R: keep `.part` + checkpoint |
| `ACTIVE` | recv `SessionClosing{other}` | `FAILED` | both | R: keep `.part` + checkpoint |
| `PAUSED` | recv `RESUME` / user resume | `ACTIVE` | both | on user resume also send `RESUME` |
| `PAUSED` | recv `CANCEL` / user cancel | `CANCELLED` | both | on user cancel also send `CANCEL`; R: keep `.part` + checkpoint |
| `PAUSED` | recv `SessionClosing{UserClosed}` | `CANCELLED` | both | R: keep `.part` + checkpoint |
| `PAUSED` | recv `SessionClosing{other}` | `FAILED` | both | R: keep `.part` + checkpoint |
| `RESUME_PENDING` | recv `RESUME_ACCEPT` | `ACTIVE` | R | seek to `chunk_offset`, wait for `CHUNK` |
| `RESUME_PENDING` | recv `RESUME_REJECT` | `REJECTED` | R | notify user |
| `RESUME_PENDING` | timeout (default 30 s) | `FAILED` | R | — |
| `RESUME_PENDING` | recv `SessionClosing{UserClosed}` | `CANCELLED` | R | — |
| `RESUME_PENDING` | recv `SessionClosing{other}` | `FAILED` | R | — |

## Special messages

| Message | Handling |
|---|---|
| `PING` / `PONG` | Session-level; ignored by transfer FSM. |
| `ERROR` | Any non-terminal → `FAILED`. `PROTOCOL_VIOLATION` also emits `CloseSession`. |
| `CANCEL` | Any non-terminal → `CANCELLED`. Ignored in terminal states. |
| `PAUSE` | Only in `ACTIVE`; otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `RESUME` | Only in `PAUSED`; otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `CHUNK` | Only in `ACTIVE` (R); otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `CHUNK_ACK` | Only in `ACTIVE` (S); otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `FILE_ACCEPT` / `FILE_REJECT` | Only in `OFFERED` (S); otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `RESUME_ACCEPT` / `RESUME_REJECT` | Only in `RESUME_PENDING` (R); otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `RESUME_REQUEST` | Only in `IDLE` (S); otherwise → `ERROR{PROTOCOL_VIOLATION}`. |
| `COMPLETE` | Only in `ACTIVE` (R); informational (R is already `DONE`). Ignored elsewhere. |

## In-flight messages

After leaving `ACTIVE`, late `CHUNK` / `CHUNK_ACK` are ignored: no `CHUNK_ACK` is
sent, progress is not updated. Only events valid in the current state change it.


# Session State Machine

## Scope

The Session FSM describes the session lifecycle from "no connection" to
"closed". It is transport-agnostic: LAN (TCP) and WAN (Relay) use the same
Session FSM, because `ITransport` abstracts the byte stream.

## States

| State | Meaning |
|---|---|
| `IDLE` | No session, transport not established. |
| `HANDSHAKING` | Transport ready, Noise handshake in progress (+ user confirmation). |
| `ESTABLISHED` | Handshake complete |
| `CLOSING` | Close initiated (user, `ERROR`, PING timeout, transport error). |
| `CLOSED` | Session closed, resources released. |

## Close reasons

`SessionCloseReason` is carried in the `SessionClosing` effect:

| Reason | Meaning | `TransferFsm` reaction |
|---|---|---|
| `UserClosed` | User pressed "Close session". | `CANCELLED` |
| `PingTimeout` | Liveness timer expired; peer is unreachable. | `FAILED` |
| `ProtocolViolation` | Peer sent an invalid frame or event. | `FAILED` |
| `TransportError` | Transport reported `CONNECTION_LOST`. | `FAILED` |
| `HandshakeFailed` | Handshake failed, user rejected, or handshake timed out. | `FAILED` (no active transfers exist in `HANDSHAKING`) |

## Transitions

| From | Event | To | Action |
|---|---|---|---|
| `IDLE` | user initiates connect / incoming request accepted | `HANDSHAKING` | start Noise handshake |
| `HANDSHAKING` | handshake OK + user confirmed | `ESTABLISHED` | start liveness timer, accept transfers |
| `HANDSHAKING` | handshake failed / user rejected / timeout | `CLOSING` | emit `SessionClosing{HandshakeFailed}` |
| `ESTABLISHED` | recv `PING` | `ESTABLISHED` | send `PONG` |
| `ESTABLISHED` | recv `PONG` | `ESTABLISHED` | reset liveness timer |
| `ESTABLISHED` | PING timeout | `CLOSING` | close transport; emit `SessionClosing{PingTimeout}` |
| `ESTABLISHED` | recv `ERROR{PROTOCOL_VIOLATION}` | `CLOSING` | close transport; emit `SessionClosing{ProtocolViolation}` |
| `ESTABLISHED` | user closes session | `CLOSING` | emit `SessionClosing{UserClosed}` |
| `ESTABLISHED` | transport error (`CONNECTION_LOST`) | `CLOSING` | emit `SessionClosing{TransportError}` |
| `CLOSING` | transport closed | `CLOSED` | — |
| `CLOSED` | — | — | terminal |

## Effect ordering

Effects from a single transition are executed in the order returned:

1. `SendError{...}` (if any) — best-effort, transport may already be broken.
2. `CloseTransport` (if any).
3. `NotifyActiveTransfers{close_reason}` — always last, so `TransferFsm`
   sees the final reason after the transport is already being torn down.

# Relay Protocol

## Frame format

    `[u8 version][u8 type][u32 length][payload]`

- **version** — `1`. Unknown version → `ERROR{PROTOCOL_VIOLATION}`, close.
- **type** — message type (see table).
- **length** — payload length in bytes, **big-endian**.
- **payload** — type-specific.

---

## Relay Message Types

| Name | Type | Direction | Payload | Used by |
|---|---:|---|---|---|
| `REGISTER` | `0x01` | C→S | `peer_id(16) ‖ pubkey(32) ‖ nonce(32) ‖ signature(64)` = 144 B | `ConnectionFsm` |
| `REGISTER_OK` | `0x02` | S→C | — | `ConnectionFsm` |
| `ERROR` | `0x03` | S→C | `code(u16) ‖ msg_len(u16) ‖ msg(msg_len)` | all |
| `RELAY_PING` | `0x04` | S→C | — | `PresenceFsm` |
| `RELAY_PONG` | `0x05` | C→S | — | `PresenceFsm` |
| `RENDEZVOUS_REQUEST` | `0x10` | C→S | `target_peer_id(16) ‖ session_nonce(32)` = 48 B | `RendezvousFsm` |
| `RENDEZVOUS_MATCH` | `0x11` | S→C | `from_peer_id(16) ‖ session_nonce(32)` = 48 B | `RendezvousFsm` |
| `RENDEZVOUS_ACCEPT` | `0x12` | C→S | `session_nonce(32)` = 32 B | `RendezvousFsm` |
| `RENDEZVOUS_REJECT` | `0x13` | C→S | `session_nonce(32) ‖ reason(u16)` = 34 B | `RendezvousFsm` |
| `RENDEZVOUS_CANCEL` | `0x14` | C→S | `session_nonce(32)` = 32 B | `RendezvousFsm` |
| `PIPE_OPEN` | `0x15` | S→C | `pipe_id(u32)` = 4 B | `RelayPipeFsm` |
| `PIPE_CLOSE` | `0x16` | S→C | `pipe_id(u32) ‖ reason(u16)` = 6 B | `RelayPipeFsm` |
| `PIPE_DATA` | `0x20` | C→S, S→C | `pipe_id(u32) ‖ data` (len ≥ 4) | `RelayPipeFsm` |


Error codes (`ERROR.code`, `RENDEZVOUS_REJECT.reason`, `PIPE_CLOSE.reason`):

| Code | Name | Where |
|---:|---|---|
| `1` | `PEER_OFFLINE` | `ERROR` on `RENDEZVOUS_REQUEST`; `RENDEZVOUS_REJECT` |
| `2` | `PEER_BUSY` | `ERROR` on `RENDEZVOUS_REQUEST` |
| `3` | `RATE_LIMITED` | `ERROR` |
| `4` | `ALREADY_REGISTERED` | `ERROR` on `REGISTER` |
| `5` | `PROTOCOL_VIOLATION` | `ERROR` + close |
| `6` | `OVERLOAD` | `ERROR` / `PIPE_CLOSE` |
| `7` | `INTERNAL` | `ERROR` |
| `8` | `USER_REJECTED` | `RENDEZVOUS_REJECT` |
| `9` | `USER_CANCELLED` | `RENDEZVOUS_CANCEL` |
| `10` | `PEER_DISCONNECTED` | `PIPE_CLOSE` |
| `11` | `SERVER_SHUTDOWN` | `ERROR` / `PIPE_CLOSE` |

`ERROR` is always the last frame on a connection being closed.

---

## Connection State Machine

One `ConnectionFsm` per accepted TCP connection. Owns TLS lifecycle, `REGISTER` exchange, transition to `REGISTERED`. After `REGISTERED`, message dispatch is in `ConnectionManager`; FSM tracks lifecycle only.

### States

| State | Meaning |
|---|---|
| `TLS_HANDSHAKING` | TLS handshake in progress. |
| `TLS_READY` | TLS established; awaiting `REGISTER`. |
| `REGISTERED` | Peer authenticated and bound. |
| `CLOSING` | Close initiated. |
| `CLOSED` | Resources released. |

Terminal: `CLOSED`.

### Events

`TlsHandshakeOk`, `TlsHandshakeFail`, `FrameReceived{type}`, `RegisterValid`, `RegisterInvalid{reason}`, `Disconnect`, `FatalError{reason}`, `Shutdown`, `CloseDone`.

### Transitions

| From | Event | To | Action |
|---|---|---|---|
| `TLS_HANDSHAKING` | `TlsHandshakeOk` | `TLS_READY` | cancel handshake timer, start register timer |
| `TLS_HANDSHAKING` | `TlsHandshakeFail` | `CLOSING` | close transport |
| `TLS_HANDSHAKING` | handshake timeout | `CLOSING` | close transport |
| `TLS_READY` | `FrameReceived{REGISTER}` | `TLS_READY` | publish `RegisterVerifyRequest` |
| `TLS_READY` | `RegisterValid` | `REGISTERED` | send `REGISTER_OK`, publish `PeerRegistered` |
| `TLS_READY` | `RegisterInvalid{reason}` | `CLOSING` | send `ERROR{reason}`, close |
| `TLS_READY` | `FrameReceived{other}` | `CLOSING` | send `ERROR{PROTOCOL_VIOLATION}`, close |
| `TLS_READY` | register timeout | `CLOSING` | send `ERROR{PROTOCOL_VIOLATION}`, close |
| `REGISTERED` | `FrameReceived{REGISTER}` | `CLOSING` | send `ERROR{ALREADY_REGISTERED}`, close |
| `REGISTERED` | `FrameReceived{other}` | `REGISTERED` | dispatch |
| `*` | `Disconnect` | `CLOSING` | close, publish `ConnectionFailed` |
| `*` | `FatalError{reason}` | `CLOSING` | send `ERROR{reason}` (best-effort), close, publish `ConnectionFailed` |
| `*` | `Shutdown` | `CLOSING` | send `ERROR{SERVER_SHUTDOWN}` (best-effort), close |
| `CLOSING` | `CloseDone` | `CLOSED` | release resources |

**Dispatch in `REGISTERED`** (in `ConnectionManager`, not FSM):

- `RELAY_PONG` → `PongReceived{conn_id}`
- `RENDEZVOUS_REQUEST` → `RendezvousRequestReceived{conn_id, target_peer_id, session_nonce}`
- `RENDEZVOUS_ACCEPT` → `RendezvousAcceptReceived{conn_id, session_nonce}`
- `RENDEZVOUS_REJECT` → `RendezvousRejectReceived{conn_id, session_nonce, reason}`
- `RENDEZVOUS_CANCEL` → `RendezvousCancelReceived{conn_id, session_nonce}`
- `PIPE_DATA` → `RelayDataReceived{conn_id, pipe_id, payload}`

**Identity rule.** Source identity of every message after `REGISTERED` is `PeerRegistry::peer_id_for(conn_id)`, never a `peer_id` from the message body. Empty binding → `PROTOCOL_VIOLATION`.

---

## Presence State Machine

One `PresenceFsm` per registered peer. Owns liveness after `REGISTER_OK`.

### States

| State | Meaning |
|---|---|
| `REGISTERED` | Peer registered and responding. |
| `DEAD` | Liveness lost or connection closed. |

Terminal: `DEAD`.

### Events

`PingTick`, `PongReceived`, `PingTimeout`, `Disconnect`.

### Transitions

| From | Event | To | Action |
|---|---|---|---|
| `REGISTERED` | `PingTick` | `REGISTERED` | send `RELAY_PING`, start pong timer, reschedule `PingTick` |
| `REGISTERED` | `PongReceived` | `REGISTERED` | reset pong timer |
| `REGISTERED` | `PingTimeout` | `DEAD` | publish `PeerDead{peer_id, conn_id}` |
| `REGISTERED` | `Disconnect` | `DEAD` | cancel timers, publish `PeerDead{peer_id, conn_id}` |
| `DEAD` | any | `DEAD` | ignore |

Defaults: `PingTick` 15 s, pong timeout 30 s (configurable, ≥ `2 × PingTick`). `PongReceived` resets pong timer. `PingTimeout` fires once per missed pong, not once per missed ping.

`PeerDead` triggers cleanup in `PeerRegistry`, `RendezvousManager`, `RelayManager`.

---

## Rendezvous State Machine

One `RendezvousFsm` per pending request, keyed by `(requester_conn_id, session_nonce)`. Duplicate `session_nonce` from same requester → `PROTOCOL_VIOLATION`. Multiple pending requests per target allowed subject to busy policy.

### States

| State | Meaning |
|---|---|
| `PENDING` | `RENDEZVOUS_MATCH` sent, awaiting `ACCEPT`/`REJECT`/`CANCEL`. |
| `ACCEPTED` | Target accepted; pipe creation requested. |
| `REJECTED` | Target rejected. |
| `CANCELLED` | Requester cancelled or disconnected. |
| `EXPIRED` | Request timed out or target disconnected. |

Terminal: `ACCEPTED`, `REJECTED`, `CANCELLED`, `EXPIRED`.

### Events

`Accept`, `Reject{reason}`, `Cancel`, `Timeout`, `RequesterDisconnected`, `TargetDisconnected`.

### Transitions

| From | Event | To | Action |
|---|---|---|---|
| `PENDING` | `Accept` | `ACCEPTED` | publish `CreatePipe{requester_conn_id, target_conn_id}` |
| `PENDING` | `Reject{reason}` | `REJECTED` | send `ERROR{reason}` to requester |
| `PENDING` | `Cancel` | `CANCELLED` | send `RENDEZVOUS_CANCEL` to target |
| `PENDING` | `Timeout` | `EXPIRED` | send `ERROR{PEER_OFFLINE}` to requester |
| `PENDING` | `RequesterDisconnected` | `CANCELLED` | send `RENDEZVOUS_CANCEL` to target (best-effort) |
| `PENDING` | `TargetDisconnected` | `EXPIRED` | send `ERROR{PEER_OFFLINE}` to requester (best-effort) |
| terminal | any | same | ignore late `ACCEPT`/`REJECT`/`CANCEL` (not `PROTOCOL_VIOLATION`) |

Pending timeout: 60 s, started when `RENDEZVOUS_MATCH` is sent.

**Busy policy** on `RENDEZVOUS_REQUEST`:

1. Target registered → else `ERROR{PEER_OFFLINE}`.
2. Target has no `ACCEPTED` rendezvous and no active pipe → else `ERROR{PEER_BUSY}`.
3. Requester has no pending request to this target → else `PROTOCOL_VIOLATION`.
4. Requester pending count below limit → else `ERROR{RATE_LIMITED}`.

Only after all four checks: FSM → `PENDING`, send `RENDEZVOUS_MATCH`.

**Correlation** by `(sender_conn_id, session_nonce)`:

- `ACCEPT`/`REJECT` must come from target connection.
- `CANCEL` must come from requester connection.
- Wrong side or unknown `session_nonce` → `PROTOCOL_VIOLATION`.

---

## Relay Pipe State Machine

One `RelayPipeFsm` per active pipe, keyed by `pipe_id`. Exactly two endpoints, both `REGISTERED`.

### States

| State | Meaning |
|---|---|
| `CREATED` | Pipe allocated; `PIPE_OPEN` not yet sent to both. |
| `OPEN` | `PIPE_OPEN` sent to both; forwarding enabled. |
| `CLOSING` | Close initiated; `PIPE_CLOSE` sent; buffers releasing. |
| `CLOSED` | Resources released. |

Terminal: `CLOSED`.

### Events

`BothOpened`, `DataFromEndpoint{conn_id}`, `EndpointDisconnected{conn_id}`, `CloseRequested{reason}`, `Overload`, `CloseDone`.

### Transitions

| From | Event | To | Action |
|---|---|---|---|
| `CREATED` | `BothOpened` | `OPEN` | send `PIPE_OPEN{pipe_id}` to both; enable forwarding |
| `OPEN` | `DataFromEndpoint{a}` | `OPEN` | forward to `b` (bounded queue) |
| `OPEN` | `DataFromEndpoint{b}` | `OPEN` | forward to `a` |
| `OPEN` | `Overload` | `CLOSING` | send `PIPE_CLOSE{pipe_id, OVERLOAD}` to both; release buffers |
| `OPEN` | `EndpointDisconnected{a}` | `CLOSING` | send `PIPE_CLOSE{pipe_id, PEER_DISCONNECTED}` to `b`; release buffers |
| `OPEN` | `CloseRequested{reason}` | `CLOSING` | send `PIPE_CLOSE{pipe_id, reason}` to both; release buffers |
| `OPEN` | `Shutdown` | `CLOSING` | send `PIPE_CLOSE{pipe_id, SERVER_SHUTDOWN}` to both; release buffers |
| `CLOSING` | `CloseDone` | `CLOSED` | release pipe record |

`DataFromEndpoint` from non-endpoint connection → `PROTOCOL_VIOLATION` in `RelayManager`, before FSM.

**Forwarding.** Payload bytes unchanged, no parse/decrypt/reorder. Per-direction byte order preserved. `PIPE_DATA` boundaries are **not** exposed to the peers' session layer — client `ITransport` sees a continuous ordered byte stream. Relay may coalesce/split `PIPE_DATA` frames; clients must not assume one `PIPE_DATA` per session frame.

**Ownership.** Connection may send `PIPE_DATA` only for a pipe where it is an endpoint → else `PROTOCOL_VIOLATION`.

---

## Backpressure

Each pipe direction has a bounded outbound queue, default 1 MiB of queued data bytes.

When `queued_bytes + incoming.size() > limit`:

1. Stop reading further `PIPE_DATA` from source connection (connection-level read pause). Control frames (`RELAY_PING`, `ERROR`, `PIPE_CLOSE`, `PIPE_OPEN`) still read — priority over data.
2. Resume reads when destination queue drains below low watermark (e.g. 50%).

If limit exceeded despite pause (single frame larger than remaining queue, or source ignores TCP backpressure) → `OPEN → CLOSING` with `Overload`, both endpoints get `PIPE_CLOSE{OVERLOAD}`.

Control frames have their own bounded queue (default 64 KiB), served before data. Full control queue → `PROTOCOL_VIOLATION`.

Individual `PIPE_DATA` frames are never dropped — would break ordered byte-stream contract.



