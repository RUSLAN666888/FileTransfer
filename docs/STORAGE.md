# STORAGE.md

## 1. Purpose

Storage is the application's local persistent storage layer. It stores known devices, transfer checkpoints, blocked peers, completed-transfer history, and application logs.

## 2. General Requirements

- Use SQLite in WAL mode.
- Enable `PRAGMA foreign_keys = ON` for every connection.
- Version the schema using `PRAGMA user_version`; execute each migration transactionally.
- Expose database access through repositories or a unified internal Storage API. Other components must not execute SQL directly.
- Use parameterized queries and transactions for related changes.
- Do not store Ed25519 or X25519 private keys in SQLite. They are stored by `IKeystore`.
- Store timestamps as Unix timestamps using one consistent format.
- Return database errors to the calling layer; database errors must not cause an uncontrolled application shutdown.

## 3. Database Schema

### 3.1. `peers`

Persistent list of known devices.

| Field | Description |
|---|---|
| `peer_id` | Unique device identifier derived from the Ed25519 public key |
| `display_name` | Device display name |
| `ed25519_public_key` | Public key of the stable identity |
| `noise_static_public_key` | Noise static X25519 public key |
| `noise_key_signature` | Ed25519 signature binding the Noise key to the stable identity |
| `trust_status` | Trust state: `unverified` or `trusted` |
| `trust_method` | Trust method: `fingerprint` or `tofu`; unset for `unverified` |
| `created_at` | Record creation time |
| `last_seen_at` | Time of the last successful connection |

Notes:
- LAN discovery alone does not create a persistent record.
- After successful cryptographic authentication, a device may be stored as `unverified`; cryptographic authentication is not equivalent to user trust.
- `fingerprint` means that the user confirmed that the fingerprints match using an independent channel.
- `tofu` means that the user explicitly accepted the current identity without independently comparing fingerprints. TOFU does not protect against a MITM attack during the first connection; the UI must make this clear.
- The fingerprint is derived from `ed25519_public_key`; a separate field is not required.
- Private keys are not stored in this table.
- A new X25519 key is accepted only after its signature has been verified using the previously trusted Ed25519 key. The public key and signature are updated together, and the trust state is preserved.
- A change to the Ed25519 identity is treated as a new identity and requires a separate user decision. The old identity must never be silently overwritten.

### 3.2. `checkpoints`

Transfer-resumption state.

| Field | Description |
|---|---|
| `transfer_id` | Transfer identifier |
| `file_size` | Total file size |
| `chunk_offset` | Offset of the next expected byte/chunk |
| `updated_at` | Time of the last update |


### 3.3. `blocklist`

List of blocked peer identifiers.

| Field | Description |
|---|---|
| `peer_id` | Identifier of the blocked device |
| `blocked_at` | Time the peer was added to the blocklist |
| `reason` | Reason for blocking the peer |


### 3.4. `history`

History of completed transfers.

| Field | Description |
|---|---|
| `history_id` | Unique history record identifier |
| `transfer_id` | Identifier of the original transfer |
| `peer_id` | Identifier of the remote device at the time of transfer |
| `direction` | `incoming` or `outgoing` |
| `file_name` | File name |
| `file_size` | File size in bytes |
| `final_state` | `done`, `cancelled`, or `failed` |
| `started_at` | Time when data transfer actually started |
| `finished_at` | Time when the transfer entered a terminal state |

### 3.5. `logs`

Application event log.

| Field | Description |
|---|---|
| `id` | Unique record identifier |
| `timestamp` | Event timestamp |
| `level` | `info`, `warning`, `error`, or `critical` |
| `category` | Event category |
| `info` | Event description |


## 4. Atomic Operations

Perform the following operations within a single transaction:
1. Update `trust_status` and `trust_method` when trust is confirmed.
2. Update `noise_static_public_key` and `noise_key_signature` after successful signature verification.
3. Finalize a transfer: insert into `history`, delete the corresponding `checkpoints` record, and update/delete the active `transfers` record.
4. Add or remove a blocklist entry.

Transfer finalization must be idempotent: processing the same event again must not create a second history record.

## 5. Constraints and Indexes

Provide the following:
- Primary keys and uniqueness constraints for `peers.peer_id`, `blocklist.peer_id`, `history.history_id`, and `history.transfer_id`;
- CHECK constraints for `trust_status`, `trust_method`, `direction`, `final_state`, and `level`;
- Length checks for cryptographic BLOB fields according to the Ed25519/X25519 key and signature formats;
- History indexes on `finished_at`, `peer_id`, and `final_state`;

The exact SQL types, index names, and migration numbers are defined in the implementation. The fields listed above are the agreed schema for the current Milestone 2.5 version.

## 6. Migrations

- The initial schema is created by the first migration.
- The current schema version is stored in `PRAGMA user_version`.
- Each migration verifies the expected starting version and runs in a transaction.
- If a migration fails, it is rolled back; the application must not continue with a partially updated schema.
- Migrations must be tested both against an empty database and against databases from previous versions.

## 7. Responsibility Boundaries

Storage is responsible for creating/opening/closing the database, migrations, CRUD operations, transactions, integrity constraints, checkpoints, transfer history, and log persistence.

Storage is not responsible for generating or storing private keys, cryptographically verifying signatures/fingerprints, LAN discovery, the Noise handshake, the user's trust decision, file transfers, or transport-path selection. Those components make the relevant decisions and use Storage to persist state.
