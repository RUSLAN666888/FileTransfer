# Roadmap

High-level milestones. Each milestone is a working, testable result — not a task list.

---

## Milestone 0 — Skeleton & CI

**Goal:** empty project builds and tests pass on Linux and Windows.

- CMake targets: 5 libraries (`infra`, `transport`, `protocol`, `domain`, `app`) + 1 executable, links downward only.
- One dummy GoogleTest per layer, as separate executable targets under `libs/<layer>/tests/`.
- GitHub Actions: build + `ctest` on `{ubuntu-latest, windows-latest}`.
- `.clang-format` + format check in CI.

**Done:** CI green on both OS; `cmake --build` works locally on both.

---

## Milestone 1 — infra

**Goal:** all external-world wrappers exist and are unit-tested.

- Crypto primitives (keypair, sign, verify, hash, AEAD, random bytes) verified against known test vectors.
  - Done: `ICrypto` (SHA-256, Ed25519 keypair/sign/verify, X25519, HMAC-SHA256, HKDF-SHA256, and ChaCha20-Poly1305) verified against known test vectors.
  - Done: `IRandomSource` — `SodiumRandom` for production, `FakeRandom` for tests.
- File system operations.
  - Done: `IFileSystem` — `read_file`, `write_file_atomic` (`.tmp` + `rename`),
    streaming `open_for_read` / `open_for_write` with `read_at` / `write_at` by offset.
    Single `std::filesystem`-based implementation for all platforms.
- Clock abstraction (testable timers).
  - Done: `IClock`, `SystemClock`, `FakeClock`.
- Keystore: identity and Noise static keypairs persisted independently.
  - Done: `IKeystore`, `FileKeystore`; identity and Noise static keypairs are stored in separate files.
  - Deferred to v1.1: OS-level protection (`0600` on POSIX, DPAPI on Windows).
- Logging:
  - Deferred: `ILogger` and `LogService` until the app layer has its first consumer. Database logging is required; no standalone plain-text logging subsystem is planned.

---

## Milestone 2 — domain (pure FSMs)

**Goal:** domain value types and state machines define identity and transfer/session lifecycle without I/O.

- Peer identity and transfer identifiers.
  - Done: `PeerId`, `IdentityService`, `TransferId`, `Checkpoint`.
- Session and transfer state machines.
  - Done: `SessionFsm` with table-driven tests.
  - Done: `TransferFsm`; integration-level tests are part of Milestone 6.
  - Deferred: `RelayClientFsm` to Milestone 7, when the relay server and `RelayClientManager` are implemented and its events can be defined against the actual relay flow.
- `PROTOCOL_VIOLATION` and session-close reason handling.
  - Done: `SessionFsm`; transfer behavior is covered as part of Milestone 6.

**Done:** identity bootstrap and `SessionFsm` tests pass; `TransferFsm` is implemented; `RelayClientFsm` is deferred to Milestone 7.

**Layout:** value types in `domain/value/` (`peer_id`, `transfer_id`, `checkpoint`, `session_close_reason`, `reason_code`, `user_message`); `identity_service` in `domain/`; `session_fsm`, `transfer_fsm` in `domain/fsm/`. Tests mirror `src/` under `tests/{infra,domain}/`.

---

## Milestone 2.5 — storage

**Goal:** schema and repositories work against `:memory:` SQLite.

- Versioned schema migrations (`peers`, `checkpoints`, `blocklist`, `history`, `logs`); no `transfers` table.
- SQLite repositories for peers, checkpoints, blocklist, history, and logs.
- History uses an auto-incrementing numeric ID and cursor-based pagination; history operations do not manage checkpoints.
- Parameterized queries, transaction-safe migrations, and `Result<T>` error handling.

**Done:** versioned schema migrations and SQLite repositories are implemented; tests cover peer trust/key updates, checkpoint persistence, blocklist operations, history insertion/pagination, and log insertion/pagination. `ILogger` and `LogService` are deferred until the app layer has a first consumer.

---

## Milestone 3 — protocol foundations

**Goal:** message framing and the secure channel work end-to-end in-process.

- Stable wire message types and frame encoding/decoding.
- Secure channel abstraction: `ISecureChannel`.
- Noise XX handshake and transport encryption over an abstract byte stream.
- In-process test: two secure channels complete the handshake and exchange encrypted data.
- Discovery packet structure and verification (signature, PeerId derivation, timestamp, sequence).

**Status:** all items are implemented and tested except the DiscoveryPacket structure and verification.

---

## Milestone 4 — LAN transport

**Goal:** TCP byte streams and UDP datagrams work independently of the application protocol on Linux and Windows.

- Define transport contracts: `ITransport`, `ITcpListener`, and `IUdpTransport`.
- Implement TCP connection establishment, listening/accepting, byte-stream reads and writes, and deterministic shutdown.
- Handle partial reads/writes, EOF, connection errors, bind/listen failures, cancellation, and bounded timeouts.
- Implement UDP send/receive for discovery datagrams, including interface-aware operation and broadcast support for the v1 LAN design.
- Represent network endpoints structurally (address family, address, port, and IPv6 scope where applicable); explicitly document the address families supported by v1.
- Isolate OS-specific socket and interface operations behind the transport/platform implementation.
- Add loopback tests for TCP and UDP, including multiple clients, partial I/O, disconnects, timeouts, cancellation, port conflicts, malformed/oversized datagrams, and resource cleanup.

**Done:** Linux and Windows transport tests pass; TCP and UDP implementations expose the contracts required by the protocol and discovery layers.

---

## Milestone 5 — LAN discovery and single-file transfer

**Goal:** two application processes on a LAN discover each other, establish a secure session, and transfer one file.

- Complete `DiscoveryPacket`: signed packet encoding/decoding and verification, including PeerId derivation, timestamp, and sequence validation.
- LAN discovery over UDP broadcast; send and receive on applicable network interfaces.
- Treat discovery as best-effort: repeat announcements with bounded intervals, handle duplicate/stale announcements, and do not infer peer unreachability from missing discovery responses.
- Keep discovery status separate from connection status; support connection to a known/manual endpoint when automatic discovery does not find a peer.
- Establish a direct TCP connection to a discovered or explicitly supplied endpoint.
- Run Noise XX over `ITransport`; verify the remote identity and apply the existing trust policy outside `NoiseSession`.
- Handle network-interface/address changes by refreshing local endpoints and restarting discovery; do not assume an existing TCP connection migrates to another interface.
- Transfer a single file end-to-end; verify the received file hash.
- Add a reproducible LAN demo script and integration tests using two processes.

**Done:** two processes discover each other, establish an authenticated secure session, and transfer a file with a matching hash.

---

## Milestone 6 — Full transfer semantics

**Goal:** all transfer semantics from the spec work over the established session.

- Multiple files: queued per direction (max 1 active per direction); priority up/down reorders the queue.
- Pause/resume: either side can pause and resume; progress freezes and continues from the same offset.
- Cancel: retains `.part` and checkpoint by default; user can delete the partial file locally.
- Crash recovery: kill process mid-transfer, restart, resume to completion; hash matches.
- Progress is based on bytes durably written by the receiver, not bytes sent.
- Test `TransferFsm` transitions and transfer-manager effects in integration scenarios.

**Done:** integration tests for pause/resume and crash recovery pass; received file hashes match.

---

## Milestone 7 — Relay

**Goal:** file transfer through the specified application-level relay works end-to-end.

- Relay connection: peer establishes an outbound TLS connection, verifies the server fingerprint, and registers with its PeerId.
- Liveness: dead connections release their PeerId within the configured timeout.
- Rendezvous: two registered peers connect through the relay; the relay forwards opaque bytes while Noise remains end-to-end encrypted.
- Relay pipe is exposed to `SessionManager` as an `ITransport`; session establishment and file transfer use the same secure-session path as direct TCP.
- Implement `RelayClientFsm` and relay client orchestration.
- Integration test with an in-process mock relay; the mock defines the wire contract.

**Done:** two clients register, rendezvous, and transfer a file; `ALREADY_REGISTERED`, `PEER_OFFLINE`, and PING timeout are handled.

---

## Milestone 8 — GUI

**Goal:** end-to-end flow through Qt6.

- Peer list (discovered, manual, history), connect, block, fingerprint/details.
- Session window: drag-and-drop + file picker, queue view with progress/speed/ETA, pause/resume/cancel, priority.
- Settings, active peers, history (with Reveal in file manager), blocklist management, identity panel, network diagnostics.
- System tray notifications for incoming session, completion, and failure.

---

## Milestone 9 — Documentation polish

**Goal:** separated, reviewable documentation.

- Split the working spec into `docs/requirements.md` (what) and `docs/design.md` (how).
- Update `architecture.md` with implementation decisions and changes.

**Done:** docs are internally consistent; no duplicated source of truth; `architecture.md` reflects the code as shipped.

---

## Cross-cutting (applied throughout, not a milestone)

- CI stays green on Linux + Windows at every commit.
- New interface appears only when a substitution scenario exists.
- Keep platform-specific socket details inside the transport/platform implementation.
- Keep discovery policy and connection orchestration out of the low-level transport.
- Architecture changes are recorded in `architecture.md`, not silently in code.
