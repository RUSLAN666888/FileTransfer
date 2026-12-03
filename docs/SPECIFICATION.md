Technical Specification: Secure P2P File Transfer Application

**Target stack:** C++20, CMake, SQLite, libsodium, Qt6, GoogleTest, boost.asio

---

## Overview

A cross-platform peer-to-peer file transfer application supporting multiple transport channels (TCP over LAN, relayed transfer over the Internet) with end-to-end encryption, peer authentication, resumable transfers.

### Scope

In scope for v1:

- One-to-one transfers between two peers (over LAN).
- LAN discovery via UDP broadcast.
- Relayed Internet transfer (relay-only; no NAT traversal).
- Persistent queue, resumable transfers, blocklist, history.


---

## Functional Requirements

### Peer Discovery

#### LAN Discovery

The application shall broadcast UDP discovery packets containing peer metadata and simultaneously listen for incoming discovery packets from other peers. Discovery operates on a configurable UDP port (default `45892`).

Broadcast is limited to the local subnet. Internet discovery in v1 is provided exclusively by the relay rendezvous protocol: the user supplies the peer's `peer_id` out-of-band (manually, via invite link), and the relay connects the two peers if both are online.

Discovery packet payload:

- Peer ID (`16 raw bytes`)
- Public key (`32 raw bytes`, Ed25519) — required for signature verification, since a hash cannot be inverted
- Listening TCP port (`u16`)
- Timestamp (`u64`, unix seconds) — packets older than 60 s (configurable) are dropped
- Sequence number (`u64`, monotonic per peer) — for deduplication and replay protection within the freshness window
- Ed25519 signature over the payload (excluding the signature field itself)

`libsecret`/`kwallet` and passphrase-encrypted files are out of scope for v1; if needed, they are a v2 candidate.

Receivers must verify `SHA-256(public_key)` truncated to 128 bits equals `peer_id`, and that the Ed25519 signature verifies against `public_key`. A mismatch in either check → the packet is rejected.

#### Peer Identity

Peer identity must be cryptographically bound to the host to prevent spoofing and impersonation (a prerequisite for DoS mitigation).

- On first launch, the application generates two independent keypairs: an **Ed25519 identity keypair** (`Ed_priv`, `Ed_pub`) and an **X25519 Noise static keypair** (`X_priv`, `X_pub`). The Ed25519 key signs the binding to the X25519 public key as specified in **Binding the Ed25519 identity to the Noise static key**.
- Both private keys are stored through `IKeystore`; they MUST NOT be stored in SQLite. The keystore implementation and its protection level are defined by the storage/security requirements. The application MUST NOT silently regenerate either key when an existing keystore is unavailable, unreadable, or corrupted: it must report that the identity keys cannot be loaded and require an explicit recovery or identity-reset action.
- The Ed25519 identity key MUST be preserved across ordinary application upgrades and reinstalls whenever the keystore is retained or restored. If the Ed25519 private key is lost and a new one is generated, the device has a **new identity**: its Peer ID and identity fingerprint change, and existing contacts will detect an identity change. The UI MUST warn before an intentional identity reset that contacts will need to verify the new identity again. A backup/restore mechanism for identity keys is a separate keystore capability and MUST preserve confidentiality; it is not equivalent to copying public contact data.
- The **Peer ID** is derived as `SHA-256(Ed_pub)` truncated to 128 bits. This provides a stable, self-certifying identifier that cannot be forged without the private key.

**Wire format.** On the wire (discovery packets, `REGISTER`, handshake), the Peer ID is transmitted as **16 raw bytes**. The public key (32 bytes) is transmitted alongside it — a hash cannot be inverted, so the key must be supplied explicitly.

**Display and storage format.** For SQLite, GUI, and logs, the Peer ID is encoded as a **base32 string without padding, uppercase, 26 characters** (RFC 4648 §6).

**Verification.** A receiver of any message containing `peer_id` and `public_key` must verify:

1. `SHA-256(public_key)` truncated to 128 bits equals `peer_id`.
2. The Ed25519 signature over the message payload verifies against `public_key`.

A mismatch in either check → the message is rejected.

#### Binding the Ed25519 identity to the Noise static key

The application uses two independent keypairs:

- **Ed25519 (`Ed_priv`, `Ed_pub`)** — the long-lived device identity. `PeerId` is derived from `Ed_pub` as specified above.
- **X25519 (`X_priv`, `X_pub`)** — the long-lived Noise static key used by the Noise `XX` handshake.

The X25519 keypair is generated independently and is not derived from the Ed25519 keypair. The Ed25519 private key signs the association between the device identity and its Noise static public key:

```text
Signature = Ed25519_Sign(
    Ed_priv,
    "my-p2p-noise-key-v1" || X_pub
)
```

The domain prefix is a protocol constant and is included as the exact byte sequence shown by the protocol definition. `X_pub` is the raw 32-byte X25519 public key. The signed input is therefore unambiguous: the fixed domain-prefix bytes followed by exactly 32 bytes of `X_pub`. A future change to the signed structure or its meaning MUST use a new domain/version prefix.

**Noise XX exchange.** Each peer uses its `X_pub` as its Noise static key. In the encrypted payload of the Noise message in which that peer's static key is revealed, it sends:

- `Ed_pub` (32 bytes);
- `Signature` (64 bytes).

The payload is carried inside Noise XX; no separate post-handshake authentication protocol or handshake-transcript signature is added.

**Verification.** For each remote peer, the receiver MUST:

1. Obtain the remote static X25519 public key from the successfully decrypted/authenticated Noise XX handshake state. Call this value `X_pub_remote`.
2. Read `Ed_pub_remote` and `Signature_remote` from the corresponding encrypted handshake payload.
3. Derive `PeerId_remote = Truncate128(SHA-256(Ed_pub_remote))` and compare it with the expected Peer ID, if one was supplied through discovery, an invitation, or relay rendezvous. A mismatch MUST abort the handshake.
4. Verify `Signature_remote` using `Ed_pub_remote` over the exact byte sequence `"my-p2p-noise-key-v1" || X_pub_remote`. A failed signature MUST abort the handshake.
5. Mark the remote identity as authenticated only after these checks succeed. Application-level session traffic and file-transfer operations MUST NOT be enabled before then.

Both sides perform these checks independently. Noise XX provides the encrypted exchange and proves possession of the X25519 static private key; the Ed25519 signature binds that Noise key to the Ed25519-derived Peer ID. A successful Noise handshake without successful binding verification is NOT an authenticated application peer.

**Key persistence and rotation.** The Ed25519 and X25519 private keys are stored locally by the keystore and MUST NOT be stored in SQLite or sent to the remote peer. The public identity key, current Noise static public key, and its Ed25519 signature may be stored in the `peers` contact record. Rotating the X25519 key requires generating a new signature with the same Ed25519 identity and explicitly re-verifying/updating the peer's binding; the Peer ID remains unchanged. Regenerating the Ed25519 identity creates a new Peer ID and is a new identity.

**Blocklist.** Blocked peer IDs are stored in SQLite (base32 string form) and rejected at discovery, handshake, and transfer layers. The blocklist is keyed by Peer ID, not by public key; a blocked peer that regenerates its key gets a new Peer ID and must be re-blocked.


#### DoS Mitigation at Discovery Layer

- Incoming LAN discovery packets from unknown peers are rate-limited per source IP (token bucket): **60 packets/minute per source IP** (configurable).
- Signature verification is performed only after a cheap structural validation pass (length, version, field presence) to avoid CPU exhaustion.
- Connection requests are subject to a per-peer handshake limit (default 3 pending per minute), tracked by peer ID and source address.
- Discovery packets carry a monotonic **sequence number** per sender. The receiving side must drop packets whose sequence number is less than or equal to the last seen value from the same `peer_id` (replay and deduplication), and must drop packets older than the freshness window (default 60 s, based on the `timestamp` field).

---

### Connection Establishment

#### Session Handshake

Peer-to-peer connection establishment must follow the Noise protocol `XX` pattern. The Noise handshake is not considered authenticated at the application level until the Ed25519-to-X25519 binding described in **Binding the Ed25519 identity to the Noise static key** has been verified in both directions. Each peer sends its Ed25519 public key and signature in the encrypted payload associated with its Noise static-key message. The receiver verifies the signature against the actual remote X25519 static key revealed by Noise and verifies that the Ed25519 public key derives the expected Peer ID.

No application-level session traffic or file-transfer operation may be enabled before the remote identity binding is verified. No additional signature over the Noise handshake hash is required.

Mutual user confirmation — the application must require explicit user confirmation on the responder side before the session is elevated to file-transfer mode. This incoming-session approval is separate from cryptographic peer authentication and from the user's decision to trust/pin the peer identity.

#### Blocklist

A peer that has been blocked by the user must not:

- be shown in the discovered peers list;
- initiate or receive a session;
- have its discovery packets accepted.

Blocklist entries persist in SQLite keyed by Peer ID.

---

### Transport Abstraction

The session layer must be agnostic to the underlying physical transport. Every physical channel — TCP, relay — is exposed through a uniform **byte-stream transport** contract. Adding a new physical medium requires only implementing this contract and registering it in the transport factory; no changes to the session, encryption, queue, or logging layers are needed.

**Transport contract.** Every transport must provide:

- **Read** — obtain bytes from the remote side. Blocking or asynchronous (implementation-defined); errors are surfaced explicitly.
- **Write** — send bytes to the remote side. May be partial; the caller is responsible for retrying the remainder.
- **Close** — release the transport. After close, further reads/writes return a connection-lost error.
- **Remote endpoint** — an opaque identifier of the peer (address, port, or relay-assigned ID), used for logging and diagnostics.

**Declared capabilities.** Each transport declares:

**Concrete transports (v1):**

- **TCP** — ordered, reliable, not lossy, unlimited MTU. Baseline LAN transport.
- **Relay** — ordered, reliable; MTU and latency are implementation-defined (the relay may impose limits).

**Boundaries.** Transport implementations must not know about sessions, encryption, or file semantics.
Providing reliable data transfer protocol is out of scope (tcp and other transport protocols are responsible for it).

**Connection path vs. logical transport.** The application distinguishes the logical peer connection from the physical network path used to carry it. A peer has one identity and one user-facing connection/session regardless of whether packets travel directly over LAN TCP, through the relay, or through a future direct Internet path. Path selection and fallback are transport-layer concerns and MUST NOT create duplicate contacts, sessions, transfer queues, or trust records.

**Future transport compatibility (v2).** UDP hole punching is a planned v2 capability, not part of v1. The current session contract is a reliable ordered byte stream. Raw UDP datagrams MUST NOT be passed directly to the session layer. A v2 direct-UDP implementation must either provide a reliable, ordered byte-stream adapter satisfying this contract, or the transport/session contract must be deliberately revised as a separate architectural change. The UX MUST remain path-agnostic: the same Connect action, peer identity, trust decision, incoming-session confirmation, session window, and transfer queue are used regardless of the selected path. The UI MAY show the active path in connection details/diagnostics, but path changes MUST NOT require user action or interrupt/recreate the logical session when a safe path migration is possible.
---


### Internet Transfer via Relay

#### Model

A relay server mediates the session without access to plaintext, following the rendezvous + end-to-end encryption pattern. The relay is a standalone service with its own specification document; this section defines only the client-side contract.

The relay is semi-trusted: it must see the control plane to route, but it must not see the payload. Compromise of the relay does not break E2EE.

Flow:

1. Both peers maintain a persistent TLS 1.3 connection to the relay. TLS protects the hop between each peer and the relay; it is not part of the end-to-end trust model.
2. After TLS is established, each peer authenticates to the relay at the application layer with an Ed25519 signature. The relay verifies the signature before registering the peer.
3. Peer A sends `RENDEZVOUS_REQUEST{peer_id_B, session_nonce}`; the relay queues it.
4. Peer B, upon receiving a matching `RENDEZVOUS_MATCH`, agrees to the session.
5. The relay sends `PIPE_OPEN` to both peers and forwards opaque byte frames between their sockets.
6. The Noise handshake runs end-to-end inside the relayed pipe, independent of the TLS layer. The relay cannot decrypt it.

### Client-Side Contract

**Transport.** TLS 1.3. The relay's TLS identity is not part of the end-to-end trust model — it only protects the hop. Only self-hosted relays with self-signed certificates are assumed. Peer must verify server's certificate's SHA256 fingerprint against its local stored one.

**Authentication.** Application-level, on top of TLS, using the peer's Ed25519 identity key. The peer MUST include its public key in the registration message, because a public key cannot be derived from a hash:

1. After TLS is established, the peer sends:

  `REGISTER{peer_id, public_key, nonce, signature}`

  where:
  - `peer_id` = `SHA-256(public_key)` truncated to 128 bits, base32-encoded;
  - `public_key` = the peer's Ed25519 public key (32 bytes);
  - `nonce` = 32 random bytes, fresh for every `REGISTER`;
  - `signature` = `Ed25519_sign(peer_id ‖ nonce)`.

2. The relay verifies, in order:

  a. **ID binding:** `SHA-256(public_key)` truncated to 128 bits equals `peer_id`. This binds the supplied key to the self-certifying ID. If not, reject.
  
  b. **Signature:** `Ed25519_verify(signature, peer_id ‖ nonce, public_key) == true`. This proves possession of the private key. If not, reject.
  
  c. **Nonce freshness:** `nonce` has not been seen within a configurable replay window (default 5 minutes). If it has, reject as replay.

3. Only after all three checks pass does the relay register the mapping `peer_id → TLS connection`.

**Registration uniqueness.** A `peer_id` MUST have at most one active registration at a time. If a `REGISTER` arrives for an already-registered `peer_id`, the relay MUST reject it with `ERROR{ALREADY_REGISTERED}`. The relay does not replace the existing registration. A peer that believes it has been disconnected MUST close its own connection first and retry registration with a fresh nonce; the relay considers the old registration dead only after a PING timeout (default 30 s).

**Liveness: RELAY_PING / RELAY_PONG.** The relay MUST detect dead connections and release their `peer_id` registration; otherwise a half-open TCP connection (after a network drop, laptop sleep, or process crash without TLS close) would permanently occupy the `peer_id` slot.

- The relay sends `RELAY_PING` to each registered peer every **15 seconds** (configurable).
- The peer MUST reply with `RELAY_PONG` immediately.
- If no `RELAY_PONG` is received within **30 seconds** (configurable, default = 2 × PING interval), the relay marks the connection dead, closes it, and removes the `peer_id → connection` mapping.
- A peer that misses PINGs due to a transient network issue MAY reconnect and re-register with a fresh nonce; the relay treats the new `REGISTER` as authoritative once the old registration is marked dead.

`RELAY_PING` and `RELAY_PONG` are relay control messages, not Noise frames. They are sent on the TLS hop and are visible to the relay. They carry no payload and no session data. They are distinct from the session-level `PING`/`PONG`, which run end-to-end inside the Noise session and are not visible to the relay.

The exact PING interval and timeout are implementation details to be tuned during testing; the architectural invariant is that **a dead connection MUST eventually release its `peer_id`**, and the relay MUST NOT rely on TCP keepalive alone for this.

**Accepted residual risk: registration DoS.** An attacker who replays a captured `REGISTER` after the nonce replay window (default 5 min) and before the legitimate peer's PING timeout can occupy the `peer_id` slot and cause a temporary denial of service. This is accepted as a residual risk for v1. It does **not** affect confidentiality or integrity: the attacker cannot complete a Noise handshake without the private key, so no session can be established. The legitimate peer recovers by reconnecting with exponential backoff after the PING timeout.

---

### Logging

#### Log Domains

Logs are partitioned into sections in the GUI:

- Errors — all failures and warnings.
- Connections — discovery events, handshake outcomes, per-peer info (Peer ID, endpoint, fingerprint).
- Transfer history.

#### Storage

All log entries must be stored in the **SQLite database**, not in plain-text log files. This enables efficient filtering, sorting, and pagination in the GUI without parsing text.

#### Requirements

- All errors are logged unconditionally to the database.
- Log view supports sorting by timestamp and filtering by filename (via SQL queries, indexed).
- Each history entry provides a Reveal in file manager action. If the file no longer exists, the application displays a appropriate warning.

---

### GUI

Qt6. The layout is at the designer's discretion within the following constraints. The application uses a unified device-centric interface; users select a peer, while the application selects the available network path.

#### Main Navigation and Devices View

The main view is **Devices** and is the startup view. It contains two clearly separated sections:

1. **Nearby** — peers discovered automatically on the local network through LAN UDP discovery. These entries are transient and represent currently/recently reachable devices; they are not automatically promoted to saved contacts merely because a discovery packet was received.
2. **My devices / Contacts** — peers explicitly saved by the user, added through an invitation/Peer ID, or automatically saved after the first successful authenticated connection. Discovery alone does not create a persistent contact. For an incoming connection, the responder's required session approval must also have been granted. Contacts persist when offline and show their current availability when known.

A peer discovered on LAN and also reachable through the relay MUST be represented by one device entry, deduplicated by `peer_id`. The entry may expose multiple available paths in its details, but MUST NOT appear as two different peers. A saved contact that is currently nearby remains in Contacts and MAY also be indicated as nearby; it must not be duplicated as a second contact.

Each device entry displays, where available:
- User-defined display name (otherwise a short Peer ID).
- Availability: Nearby, Online, Offline, Connecting, or Busy, as applicable. Availability is an observation, not proof of identity or trust.
- A small path hint (e.g. LAN or Relay) when useful; the active path is shown in connection/session details.
- Trust status: Not verified / Trusted, and a warning state if a previously trusted identity changes.

Per-device actions include **Connect**, **Details**, **Save to contacts** (for transient peers), and **Block**. Details show full Peer ID, identity fingerprint, public-key information, last-seen time, and available connection paths. A blocked peer MUST NOT be shown in Nearby or Contacts and MUST be rejected by discovery, connection, and session layers as specified above.

The view MUST also provide **Add device**. A user can add an Internet contact by pasting/entering a Peer ID or opening an invitation link. An invitation contains public connection information only (at minimum Peer ID and the relay rendezvous information required by the client); it MUST NOT contain private keys or grant transfer authorization. Sharing or importing an invitation does not itself mark the peer as trusted and does not bypass incoming-session confirmation. A QR representation MAY be provided as a convenient encoding of the same invitation.

There is no global searchable peer directory in v1. Internet peers are found by out-of-band exchange of a Peer ID/invitation and rendezvous through the configured relay. A contact may remain saved while offline; the UI MUST distinguish Offline from Removed/Deleted.

#### Connection and Path Selection

The user presses **Connect** on a device entry. The application selects a viable path automatically:

- Prefer a direct LAN TCP connection when the peer is reachable on the local network.
- Otherwise use the configured relay rendezvous path when both peers are online.
- If no supported path is currently available, show an actionable Offline/unreachable state; do not create a session window that appears connected.

If multiple paths are available, path preference and fallback are automatic. The user MUST NOT need to understand or choose between LAN, relay, or future UDP hole punching for an ordinary connection. The application MAY expose an advanced diagnostic override, but it MUST NOT be required for normal use.

For v2, UDP hole punching is another candidate direct path in this same path-selection mechanism. Its availability may change the path hint (for example, Direct), but MUST NOT change the device list, contact identity, Connect action, trust model, incoming confirmation, or transfer workflow. If hole punching fails, the application falls back to another available path (e.g. relay) without asking the user to reconnect, where technically possible. A path transition MUST preserve the logical session and transfer state; if seamless migration cannot be guaranteed, the application must clearly report a temporary reconnect and resume transfers using the existing checkpoint/resume mechanism rather than presenting a new peer or a new transfer.

#### Identity and Trust UX

Discovery, invitation import, and relay presence identify a candidate peer; none of them alone establishes trust. The UI MUST distinguish at least these concepts:

- **Discovered / Known** — a Peer ID was observed or entered.
- **Authenticated** — the peer completed the authenticated connection handshake.
- **Trusted** — the user accepted/pinned the peer identity according to the trust policy.

The identity fingerprint is the full SHA-256 digest of the 32-byte Ed25519 public key (256 bits), displayed as grouped hexadecimal bytes or an equivalently unambiguous representation. The 128-bit Peer ID is a compact identifier and MUST NOT be presented as a substitute for the full fingerprint when the user is asked to verify identity. The fingerprint is stable when only the X25519 Noise key is rotated; it changes when the Ed25519 identity changes.

On first connection to a peer, the application first completes the cryptographic handshake and verifies the Ed25519-to-X25519 binding. It then computes the identity fingerprint as `SHA-256(Ed_pub_remote)` and displays the peer's display name (if known), Peer ID, and full identity fingerprint (with a copy action) to the user. The user obtains the expected fingerprint from the peer through an independent trusted channel (for example, in person or a separate voice/video call) and compares the two values. If they match, the user explicitly selects **Trust this identity**; if they do not match, the user rejects the connection. The application MUST NOT infer human-verified identity from discovery, a successful handshake, or a matching Peer ID alone. If the user elects to proceed without out-of-band comparison, the UI MUST clearly label the decision **Trusted (TOFU / not independently verified)** and explain that first-use trust does not provide strong protection against an active first-connection MITM. Merely discovering a peer, importing an invitation, or seeing it online MUST NOT mark it Trusted.

A previously trusted peer reconnects without repeated trust prompts while its pinned Ed25519 identity remains unchanged and its current Noise-key binding verifies. If the Ed25519 identity or derived Peer ID changes, the application MUST stop before enabling file transfer and show a prominent identity-changed warning that includes the previously pinned and newly presented fingerprints. It MUST NOT silently overwrite the stored trust record or treat the new identity as trusted. The user must obtain and compare the new fingerprint through an independent trusted channel, then explicitly re-verify/re-trust the new identity. Until that process is completed, file-transfer operations MUST remain disabled. The UI should distinguish **Trusted (fingerprint verified)** from **Trusted (TOFU / not independently verified)** so that the trust label does not overstate what the user actually checked.

A Noise-key rotation under the same Ed25519 identity preserves the Peer ID and identity fingerprint. If the new X25519 key is accompanied by a valid Ed25519 signature from the already-trusted Ed25519 identity, the application may accept the new binding, update the stored X25519 public key and signature atomically, and record/show a non-blocking **Noise key updated** event. This is not a new peer identity and does not by itself require the user to trust a different Ed25519 identity. An invalid or missing signature MUST abort authentication and show a security warning.

For a Trusted contact, the normal device/contact row should show its display name, a clear **Trusted** indicator, and availability (Nearby/Online/Offline). The full Peer ID and full identity fingerprint belong in the device Details view; the fingerprint may be shortened in the ordinary row, but the full value must be available for inspection and copying. Connection/session details should show the authenticated identity status and active path (LAN/Relay), not expose private keys. The UI MAY show a short fingerprint suffix in the session header as a quick visual cue, but it is not a replacement for the full fingerprint in Details.

The cryptographic protocol binds the authenticated Noise static key to the Ed25519-derived Peer ID using the signed binding defined above. A matching Peer ID alone does not prove that the Noise static key belongs to that Peer ID.

#### Incoming Session Flow

When a peer requests a session, the receiver gets a system-tray notification and an in-app incoming-session prompt. The prompt identifies the peer using its saved display name (if any), Peer ID, and trust status, and provides **Accept** and **Reject** actions. A first-time or untrusted peer MUST be clearly marked. The responder's explicit confirmation is required before the connection is elevated to file-transfer mode, as required by Session Handshake.

Accepting a session does not require per-file confirmation: after the session is established, incoming files are accepted automatically into the configured download folder, subject to filename/path validation. The receiver can pause or cancel transfers from the session view. Rejecting a session does not add the peer to the blocklist; blocking is a separate explicit action.

#### Session View

The application supports exactly one active session at a time per peer/application instance, as specified by the session model. The session view contains:
- Peer display name and Peer ID.
- Trust/fingerprint status.
- Connection state and active path (LAN TCP / Relay; future direct UDP path when implemented).
- Outgoing queue (sender) and incoming queue (receiver).
- Per-transfer progress, speed, ETA, and controls.
- Session-level status: total bytes confirmed/written and session duration.
- **Add files** (drag-and-drop including folders, and manual file picker).
- **Close session**, which tears down the logical session and all its transfers.

Adding files appends them to the outgoing queue; the first queued transfer starts automatically. No extra send confirmation is required after the user has explicitly connected and added files. A path change MUST NOT open another session window or duplicate queue entries.

#### Additional Views

The application must provide:
- **Settings:** default download folder, discovery port, relay URL/configuration, log level, keystore path, and other operational settings. Transport selection MUST NOT be a mandatory user choice in the standard UI.
- **Active session/status:** current peer, connection state, active path, and live throughput.
- **Transfer history:** persistent table backed by SQLite, with Reveal-in-file-manager action.
- **Blocklist:** view, unblock, export/import.
- **Identity:** own Peer ID, fingerprint, and public key; key regeneration with an explicit warning that it creates a new identity and requires contacts to verify the new fingerprint. The application MUST NOT regenerate keys automatically after keystore load failure.
- **Network diagnostics:** relay connection state, discovered endpoints, path attempts/failures, and active path. Diagnostic details must not expose private keys or other secrets.

#### Sending Flow

1. The user opens Devices and selects a peer from Nearby or Contacts, or adds a peer using a Peer ID/invitation.
2. The user presses **Connect**. The application chooses the best available path and performs the authenticated handshake.
3. On first contact, the user reviews and accepts the peer identity/trust prompt. A previously trusted unchanged peer does not require repeated trust confirmation.
4. If the remote peer must approve the incoming session, that peer explicitly accepts it.
5. The session view appears. The sender adds files by drag-and-drop or Browse.
6. Files enter the outgoing queue; the first transfer starts automatically.

No separate confirmation dialog is shown for each outgoing file. The incoming-session confirmation remains mandatory on the responder side. Transport path selection and path fallback are automatic and do not alter this flow.

**Sender controls** (per transfer):
- **Pause / Resume** — active transfer only.
- **Cancel** — any transfer (active or queued).
- **Priority up/down** — queued (inactive) transfers only.
- **Add files** — appends to the queue at any time.

#### Receiving Flow

Once the session is established, incoming files are accepted **automatically** — no per-file confirmation dialog. The receiver sees each file in the incoming queue as it arrives (sender sends `FILE_OFFER{transfer_id, file_name, file_size, }` before the first `CHUNK`). Files are written to `.part` files with atomic rename on completion.

**Per-file controls** (receiver, in the session widget):
- **Pause / Resume** — active transfer only.
- **Cancel** — any transfer; the `.part` file and checkpoint are retained by default, with a "Delete partial file" action available locally.

#### Pause and Resume Semantics

Pause and Resume are **symmetric**: either peer can initiate, and the other peer honors it via `PAUSE{transfer_id, reason}` / `RESUME{transfer_id}`.

- **Sender pauses** → receiver sees "Paused by sender"; progress freezes.
- **Receiver pauses** → sender sees "Paused by receiver"; progress freezes.
- **Resume** works the same way: either side can resume, and the other side continues.

#### Cancel Semantics

Cancel is **symmetric** and affects both peers:
- Sender cancels → `CANCEL{reason=USER_CANCELLED}` → receiver stops receiving; the `.part` file and checkpoint are **retained** by default, with a "Delete partial file" action available locally.
- Receiver cancels → `CANCEL{reason=USER_CANCELLED}` → sender stops sending; the receiver keeps the `.part` file and checkpoint for a potential resume.
- Cancel does **not** tear down the session; other transfers on the same session (if any are queued) continue.
- Close session (a separate action) tears down the entire session, including all transfers.

#### Progress Display

Progress is shown consistently on both sides:
- **Sender:** driven by `CHUNK_ACK{received_up_to}`. The progress bar shows `received_up_to / file_size` — bytes durably written by the receiver. The sender's own `bytes_sent` MAY be shown as a secondary indicator, but MUST NOT be used as the primary progress.
- **Receiver:** driven by `bytes_received` from the checkpoint.
- **Update cadence:** every `CHUNK_ACK` (every N chunks or T ms). Between ACKs, the bar shows the last confirmed value; a "waiting for ACK" indicator appears if no ACK is received for more than 2× the ACK interval.
- **Speed and ETA:** computed from the delta of `received_up_to` over a sliding window (default 5 s), smoothed with an exponential moving average.
- **On resume:** the progress bar starts at the offset returned in `RESUME_ACCEPT{offset}` (sender) or `bytes_received` (receiver).

#### Transfer States

Each transfer widget displays a state badge:

| State | Badge | Actions |
|---|---|---|
| `receiving/sending` | Progress bar + speed + ETA | Pause, Cancel, priority up/down (if queued) |
| `paused` | "Paused by you" / "Paused by peer" | Resume, Cancel |
| `cancelled` | "Cancelled" (greyed out) | Delete partial file |
| `failed` | Red bar, error message | Retry, Delete partial file |
| `done` | Full bar, "Completed" | Reveal in file manager |

#### Session Busy and Notifications

If a new session is requested while one is active (incoming `RENDEZVOUS_MATCH` or outgoing attempt), it is **rejected automatically** with `SESSION_BUSY`. No user prompt is shown. The requesting peer surfaces a human-readable message and MAY retry later with exponential backoff.

Notifications:
- **Incoming session** → system tray notification + optional sound and in-app prompt.
- **Transfer completion** → notification ("File sent to <peer>" / "File received from <peer>").
- **Transfer failure** → notification + red badge in the GUI.
- **Peer busy / offline** → informational message in the relevant device/session view; no modal dialog is required.

#### Persistence Rules

- Saved contacts, user-defined names, pinned trust information, and blocklist entries are persistent.
- Nearby discovery observations are transient. The application MAY persist a `last_seen` timestamp for known contacts, but MUST NOT persist every discovery packet as a permanent contact.
- Relay online state, current endpoints, path probes, and active path are runtime state; they are refreshed and MUST NOT be treated as durable contact identity.
- A contact remains in the list while offline until the user removes it.
- LAN and relay observations for the same Peer ID update one logical peer record.


# Threat Model

## 1. Scope

Two deployment modes with separate threat models:

| | LAN Mode | WAN Mode |
|---|---|---|
| Topology | Direct peer-to-peer | Peer ↔ Relay ↔ Peer |
| Relay | No | Yes (semi-trusted) |
| Network | Trusted LAN | Untrusted Internet |
| Encryption | Noise (E2EE) | TLS (hop) + Noise (E2EE) |
| Metadata visible to | LAN hosts | Relay |

Out of scope: host OS compromise, physical access, side-channels, global adversaries, traffic analysis.

## 2. LAN Mode

### Assets

- Payload (file contents).
- Peer identity.
- Availability of the direct channel.

### Trust boundaries

One: the LAN segment. Both endpoints are trusted. No intermediary.

### Adversaries

- Passive LAN observer (mirrored port, ARP spoofing).
- Compromised peer with a valid key.
- External attacker if the LAN is routed.

### STRIDE

| STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|
| **S**poofing | Forged `peer_id` in discovery | Ed25519 signature; `SHA-256(pubkey) == peer_id` checked before trust | Private key compromise |
| **S**poofing | Impersonation in handshake | Noise `XX` plus Ed25519 signature binding the remote X25519 static key to the Ed25519-derived Peer ID | Ed25519/X25519 private-key compromise; first-use MITM if the user does not compare the identity fingerprint out of band |
| **T**ampering | Modified file content | Noise AEAD per frame | — |
| **T**ampering | Modified discovery packet | Signature covers full payload; sequence + timestamp | — |
| **R**epudiation | Peer denies a transfer | SQLite transfer history with timestamps | No cryptographic non-repudiation |
| **I**nformation disclosure | Passive LAN capture | Noise E2EE | Metadata (endpoints, timing) visible in LAN |
| **I**nformation disclosure | Discovery metadata in broadcast | Unavoidable for UDP broadcast; minimal fields only | **Accepted:** peer_id, port, presence visible to LAN |
| **I**nformation disclosure | Key exfiltration | File written atomically; no OS protection in v1  | Any local user can read the key file; cloud sync and backups carry it in plaintext. Out of scope for the channel threat model; v1.1 adds 0600 / DPAPI. |
| **D**enial of service | Discovery flood | Per-source-IP token bucket; structural validation before signature; sequence/timestamp dedup | LAN-level DoS outside app control |
| **D**enial of service | Handshake flood | Per-peer handshake limit (3 pending/min) | OS resource exhaustion |
| **E**levation of privilege | Path traversal via filename | Sanitization: strip directories, reject `..`, reject reserved names, canonical path check | — |

### Out of scope (LAN)

- Switch or cabling access.
- Host OS compromise.
- Side-channels.
- Traffic analysis.

**Compromised peer with a valid key.** A peer whose host is compromised (malware, stolen key) or a malicious participant. Noise mutual auth does not protect against it: the peer proves possession of its key, because it has the key.

In v1, the application does **not** attempt to defend against a compromised peer at the protocol level beyond:
- Path sanitization for incoming filenames — prevents writing outside the download folder.
- State machine validation — invalid transitions are rejected with `PROTOCOL_VIOLATION`.

## 3. WAN Mode

### Assets

- Payload.
- Peer identity.
- Metadata (who talks to whom, when, volume).
- Control-plane integrity (`REGISTER`, `RENDEZVOUS_REQUEST`, `PIPE_OPEN`).
- Relay availability.

### Trust boundaries

1. Peer ↔ relay — untrusted; TLS 1.3.
2. Relay — **semi-trusted**: sees control plane and metadata, must not see payload.
3. Relay ↔ peer — untrusted; TLS 1.3.

Compromise of the relay does not break E2EE.

### Adversaries

- Passive WAN observer.
- Active WAN MITM.
- Malicious or compromised relay.
- Compromised peer.
- DoS attacker.
- Unauthenticated relay abuser.

### STRIDE

| STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|
| **S**poofing | Forged identity at relay registration | Ed25519 signature over `peer_id ‖ nonce`; relay checks `SHA-256(pubkey) == peer_id` | Private key compromise |
| **S**poofing | Relay impersonation | TLS 1.3 + SHA-256 fingerprint pinning (self-signed relay cert) | Leaked or misconfigured fingerprint |
| **S**poofing | Peer impersonation end-to-end | Noise `XX` plus Ed25519 signature binding the remote X25519 static key to the Ed25519-derived Peer ID; relay sees only ciphertext | Ed25519/X25519 private-key compromise; first-use MITM if the user does not compare the identity fingerprint out of band |
| **S**poofing | Key substitution for a known `peer_id` | Ed25519 signature over domain prefix + Noise X25519 static public key; receiver compares the signed key with the actual Noise static key and verifies the Ed25519-derived Peer ID | Ed25519/X25519 private-key compromise; first-use trust still requires out-of-band fingerprint comparison to resist an active MITM |
| **T**ampering | Modified control messages | TLS 1.3 AEAD; Ed25519 over `REGISTER` | Malicious relay may drop/reorder (detected by timeouts, not prevented) |
| **T**ampering | Modified payload | Noise AEAD per frame | — |
| **R**epudiation | Peer denies a transfer | SQLite history | No cryptographic non-repudiation; relay logs untrusted |
| **I**nformation disclosure | Relay reads payload | Noise E2EE; relay forwards opaque frames | — |
| **I**nformation disclosure | Metadata visible to relay | **Accepted:** relay is semi-trusted; sees Peer IDs, timing, volume | Communication graph visible to relay |
| **I**nformation disclosure | Metadata visible on WAN path | TLS 1.3 on the hop | Traffic analysis of TLS record sizes/timing |
| **I**nformation disclosure | Key exfiltration | File written atomically; no OS protection in v1  | Any local user can read the key file; cloud sync and backups carry it in plaintext. Out of scope for the channel threat model; v1.1 adds 0600 / DPAPI. |
| **D**enial of service | Registration flood | Per-PeerID and per-IP token bucket; Ed25519 required before registration | Relay capacity |
| **D**enial of service | Registration slot occupation via replay | One registration per `peer_id`; relay does not replace live registration | **Accepted:** temporary DoS; no session can be established without the private key; peer recovers via reconnect |
| **D**enial of service | Relay outage | Single relay, no failover | Single point of failure by design (v1) |
| **E**levation of privilege | Unauthenticated relay abuse | Ed25519 required for `REGISTER` | Key compromise under that identity |
| **E**levation of privilege | Path traversal via filename | Same sanitization as LAN mode | — |

### Out of scope (WAN)

- Relay OS compromise (E2EE survives; availability does not).
- Physical relay access.
- Traffic analysis on the WAN path.
- Relay logging policy, billing, abuse handling.
- **Host compromise. If the host is compromised, the attacker reads source files and `.part` files directly, and reads the private key from the keystore. E2EE protects the channel, not the endpoints. Defending the key against a compromised host is meaningless for this application.**

## 4. Accepted Residual Risks (v1)

1. **Metadata visible to relay** — relay is semi-trusted; sees Peer IDs, timing, volume. Out of scope to protect (candidate for research/v2).
2. **Key file has no OS-level protection in v1.** The keypair is writtenvia `write_file_atomic` with no permissions (POSIX) and no encryption (Windows). Any local user can read the file; cloud sync and backups carry it in plaintext. This is a deliberate v1 trade-off: the keystore is a convenience, not a security boundary. v1.1 will add `0600` (POSIX) and DPAPI (Windows).
3. **Registration DoS** — replay of `REGISTER` after the nonce window can occupy a `peer_id` slot temporarily. No confidentiality or integrity impact.
4. **Discovery metadata in LAN** — UDP broadcast is readable by any LAN host. Unavoidable for LAN discovery.
5. **No cryptographic non-repudiation** — history is stored locally; not a proof against a third party.

## 5. Not Yet Analyzed (Future Work)

- Timing side-channels on relay (`PIPE_OPEN` timing, frame sizes).
- Amplification via `RENDEZVOUS_REQUEST` (queued requests, memory growth).
- State exhaustion in incomplete handshakes.
- Traffic analysis resistance (padding, dummy traffic) — research direction.
