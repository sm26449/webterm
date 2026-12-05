# Encryption at rest (design, 3.8)

Status (2026-11-27, for the 3.8.0 release): **phase 1 is implemented**; the operator guide is
[docs/INSTALL.md → Encryption at rest](../INSTALL.md#encryption-at-rest), the alarms and what to do
about them are in [docs/RUNBOOK.md → Encryption at rest](../RUNBOOK.md#encryption-at-rest-alarms-and-what-to-do),
and the rule is [INV-14](INVARIANTS.md#inv-14). This document started as proposal v4 (three
independent reviews, Codex, 2026-11-22; reports kept locally in `.audit/`) and grew with the
implementation notes of every PR; §12 is normative and wins over any earlier wording, including
§1–§11, which describe the 3.7 starting point and the original plan.

| Part | 3.8.0 | Where |
|---|---|---|
| Master key outside the volume, `keys.wtk` key manifest, boot contract (refuse before any change, no fallback), process lock | implemented | §3, §12.2, §12.9 |
| One-way migration of a 3.7 volume (old key proven on the database first) | implemented | §12.9 |
| `WTS1` container for every backup and snapshot the gateway writes (download, scheduled `.wts`, cloud / SFTP / FTPS, pre-restore copy); verified restore before staging | implemented | §12.10 |
| Host archives `WTBK2` (`scripts/backup.sh`): streamed, any size, free-space reserve, scratch in `backups/.work` | implemented | §12.10.1 |
| Encrypted recordings `WTX1` (opt-in, `WEBTERM_TX_RECORDINGS=1`) and the background migration of plaintext ones | implemented | §12.1, §12.11, §12.11.5 |
| Compressed records (`WTX1` v2, on by default) and the recompaction of v1 recordings | implemented | §12.11.14 |
| Erasure journal `WTJ1`, off-host attestation (SFTP / FTPS only), quarantine, Owner recovery / release, conflict resolution, retiring a destination | implemented (Owner panel in Settings → Backup, and the API) | §12.5, §12.11.4, §12.11.8 |
| Control socket for host backups of a running gateway with encrypted recordings | implemented | §12.11.3 |
| Downgrade guard in `deploy.sh` / `rollback.sh` / `upgrade.sh` | implemented | §12.9, INV-14 |
| Incremental host backups (backup sets `WTBS1`) | **planned for 3.9.x**, design revision 3 (review + re-review dispositions, owner answers) | §12.10.2 |
| The database file (SQLCipher) | **not in 3.8.0**; phase 2 after its supply-chain gate | §7 |
| `agent-signing.key`, `vapid.key`, `setup-token` under the keyring | **not in 3.8.0**: plain files in the volume (the signing pair travels inside the encrypted `WTS1` of every backup) | §10 |
| Master key rotation command, recovery-kit export (UI / CLI) | **not in 3.8.0** | §3.3, §11 |
| Re-encryption of `FK_legacy` values (the forward-token HMAC key still derives from it) | **not in 3.8.0** | INV-14 limits |
| Google Drive / Dropbox as erasure attestation destinations | **not in 3.8.0** | §12.11.4 |

Out of scope by design: a compromised running gateway or root on the live host (N1), and a VM
snapshot that includes memory (§2). Owner decision 2026-11-22: session recordings and everything
about clients and users are encrypted at rest, on every installation. 3.8.0 delivers the keys,
the backups and the recordings; recordings are still an opt-in there (an upgrade never turns them
on, INSTALL.md lists the checks), and the database follows in a later phase.

## 1. Where we are today (3.7.1)

Encrypted: individual secrets in SQLite with Fernet (`security.encrypt_secret`): host credentials
and agent tokens, deploy keys, connection credentials, TOTP secrets, SMTP and cloud-backup secrets,
the agent CA private key. Backup downloads and cloud uploads: scrypt + AES-GCM with a passphrase.
Tokens (API, web sessions, share and replay links) are stored as hashes.

Not encrypted:

| Data | Where | Sensitivity |
|---|---|---|
| Session recordings `transcripts/<sid>.out` / `.cast`, `transcripts/arhiva/`, cap temp files | data volume | highest: everything the terminal showed |
| SQLite file + WAL: emails, names, IPs, user agents, titles, notes, command history, audit details, alerts, snippets, host notes and addresses, push subscriptions | data volume | high: personal data and an infrastructure map |
| Scheduled local snapshots `backups/*.wtsnap` and pre-restore `.keep` (DB + vault key + recordings) | data volume | highest: a full plaintext copy |
| `agent-signing.key` (fleet update signing key, when no passphrase), `vapid.key`, `setup-token` | data volume | high (signing key: affects the whole fleet) / medium |

And the Fernet key (`data/secret`) **lives in the same volume** and inside every backup, so today's
field encryption protects only a leaked database file on its own.

## 2. Threat model and what we promise

The promise depends on where the key is. The UI and docs show the installation's **protection
state**, not a blanket claim.

| Capture | Key in the volume (legacy) | Key file on the same host | Key off-host (KMS / mounted at boot from elsewhere) |
|---|---|---|---|
| Copy of the data volume only | readable | **protected** | **protected** |
| A backup / snapshot archive alone (new scheme) | protected | protected | protected |
| That archive **plus** a copy of the volume | readable (the MK is in the volume) | protected | protected |
| Full disk image / VM snapshot of the host | readable | readable (key file is on that disk) | **protected** |
| VM snapshot including RAM, swap, core dumps | readable | readable | readable (key in memory) |
| Code running in the gateway / root on the live host (N1) | readable | readable | readable |

Operator wording: *"A copy of the data volume can be read only with the master key. To be protected
against a copy of the whole host, keep the master key off that host."*

Not protected, stated in the docs: N1 a running compromised gateway or host root; N2 the operator
(self-hosted: the operator is the customer); N3 live traffic (TLS/mTLS); N4 metadata leaks that
survive encryption: file names (session ids), sizes, mtimes and write rhythm, the Traefik edge
files (IPs of connected agents), and with the DB not yet encrypted (phase 1) everything in it; N5
an attacker who can replace the **whole** state (DB, files and index together) with an older
authentic copy (rollback, §4.4); N6 data outside the gateway (managed hosts, the operator's own
exports, proxy logs, the backup provider's own copies).

## 3. Keys

### 3.1 Hierarchy

```
Master key  MK (32 B)                      key file / env / (legacy) volume
 ├─ K_man = HKDF(MK, "wt/v1/manifest")    authenticates keys.wtk (§12.2)
 ├─ K_mw  = HKDF(MK, "wt/v1/mkwrap")       wraps the stable keys below (AES-KWP, §12.2)
 ├─ KWK   random 32 B, stable              wraps the data keys and per-session RKs (AES-KWP)
 ├─ SNK   random 32 B, stable              local snapshot containers (§6, §12.6)
 └─ keyring (in the key manifest file, not in the DB — §12.2):
     ├─ DBK       random 32 B              SQLCipher key (phase 2)
     ├─ FK_legacy = today's data/secret     existing Fernet fields, unchanged until re-encrypted
     ├─ FK        random 32 B              new Fernet fields
     └─ per-session RK (random 32 B, wrapped by KWK, row in `session_keys`)
          └─ per generation: K_hdr, K_rec, K_idx = HKDF(RK, …)    (§12.1)
```

- **Independent keys per purpose**, so DB rekey, Fernet migration and MK rotation are separate
  operations. Today's 32-byte `data/secret` is kept **as a wrapped data key** (`FK_legacy`), not
  re-derived: existing secrets keep decrypting; they are re-encrypted under `FK` by a verified,
  resumable migration and `FK_legacy` is retired only after a full coverage check. The
  forward-token HMAC sub-key keeps its current derivation from `FK_legacy` until then.
- **Envelope binding:** AES-KWP has no AAD, so the key type and the wrapping-key id are wrapped
  together with the key (§12.2); the binding to the installation comes from the manifest MAC, and
  for a session's RK from the descriptor MAC (`rk_hash`). A wrapped key cannot be replayed into
  another slot.
- **Wrapping** is AES-KWP (RFC 5649), deterministic, so there is no wrap nonce budget; the exact
  byte rules are in §12.2.

### 3.2 Sources and the boot contract

Sources, by precedence: `WEBTERM_MASTER_KEY_FILE` (default `/run/secrets/webterm_master_key`) →
`WEBTERM_MASTER_KEY` (env; warned: visible in container metadata) → legacy in-volume key.

- File content is canonical: exactly 32 bytes after base64 decoding; mode must not be group/world
  readable; never logged.
- **An installation manifest** (in the volume: installation id, MK id = HMAC(MK, "id"), keyring
  version, format versions, migration state; authenticated with KWK) is checked **before** the DB
  schema runs and before any writer opens:
  - no manifest, no data → bootstrap (§3.3);
  - manifest present and MK matches → start;
  - a source is **configured but missing or invalid**, or the MK does not match the manifest →
    **refuse to start**, change nothing on disk (no new key, no fallback to another source). The
    error names the problem without the key. Restarting twice with a wrong key leaves the disk
    byte-identical.
- **New installations:** refuse to start without an external key source, unless the operator
  explicitly sets `WEBTERM_KEY_IN_VOLUME=1` (shown as "reduced protection" in System health).
  `install.sh` and the production compose create the key file, so the default path just works.
- **Existing installations (upgrade to 3.8):** start in a declared *legacy* state with the old key;
  `upgrade.sh` creates the key file, the app wraps the keyring under it, verifies, then removes the
  in-volume key (atomic, fsynced). Until then System health shows "master key stored next to the
  data".

### 3.3 Bootstrap, rotation, recovery

- Bootstrap writes the keyring and the manifest atomically (create with restrictive mode at open,
  `O_NOFOLLOW`, fsync of file and directory).
- **MK rotation:** resumable re-wrap of the keyring (dual-read: old and new KWK; single-write: new),
  audited; the old MK is retired only after a coverage check; old MKs needed for older backups are
  listed (ids, dates) so the operator can keep them offline for the backup retention. Rotation does
  **not** help if the old MK was copied together with the old envelopes; the docs say so.
- **Recovery kit:** the MK is never shown by default. An Owner can export it after re-auth (no-store
  response) or the operator exports it with the CLI. The kit holds the installation id, MK id,
  versions, a checksum and validated restore instructions; never sent by email. "Kit confirmed"
  requires a check of the material (paste it back / CLI verify), not just closing a dialog.

## 4. Recordings: segments `WTX1`

### 4.1 Segments and keys (no nonce reuse, by construction)

A recording is a sequence of **segments**. Each writer start (session start, reattach after a
gateway restart, after a crash, after a restore, after the size cap, after any ambiguous write
error) opens a **new segment** with a fresh random 128-bit `gen_id` and its own keys (§12.1). A
segment is never reopened for writing. Nonces, limits and the roll-over point are fixed in §12.1. One writer per (sid, kind) at a time, enforced by a per-session lease
(§5).

### 4.2 Byte format (overview; the bytes are in §12.1)

```
header: see §12.1 (64 B immutable + HMAC-SHA-256, no AEAD nonce spent on it)
record: see §12.1 (type u8 | len u32 LE | seq u32 LE | ciphertext | tag)
seal: a record of type SEAL (superseded in detail by §12.1)
```

- Readers require `seq` to be exactly the previous seq + 1, starting at 0: a moved, duplicated or
  dropped record fails.
- A sealed segment's seal proves completeness (count and length).
- The **live** segment has no seal; the writer publishes a **commit watermark** (seq, plain length)
  in the session's row after each fsync. Records beyond the watermark that fail to authenticate are
  a torn write (dropped silently, the writer has already moved to a new segment); a bad tag or a gap
  *below* the watermark is corruption (error, alarm).
- Once a session has been migrated, a plaintext file for it is **refused** (no downgrade); the
  session row records the format.
- `.cast`: records are opaque bytes; readers rebuild lines across records (bounded line length).
  No event is ever rewritten or split: a download stays byte-identical to the plaintext file.

### 4.3 Index and readers

- An optional `<sid>.<kind>.<gen>.idx` (offsets per record), authenticated with a key derived from
  the segment key, bound to gen_id, record count and the watermark. It is a cache: missing or stale
  → bounded rebuild by scanning record lengths, then authentication before returning bytes.
- All readers go through one module (`txstore.py`) and pin a (segment list, watermark) snapshot at
  open; on a concurrent cap or migration they retry from a fresh snapshot, never mixing inodes.
- Behaviour kept exactly as today (each with a test): fresh attach reads up to the flushed boundary;
  resume/unlock reads from an exact logical offset; preview, search (bounded, last 4 MiB per
  session, 128 MiB per query) and OSC 133 offsets use **logical plaintext offsets**, separate from
  ciphertext positions and from the agent's offsets.
- Downloads keep their RBAC, step-up, token and no-store preconditions. Byte ranges are served on
  plaintext offsets. Public redacted replay keeps redacting on the decrypted stream, across record
  boundaries; caches are keyed by segment, redaction policy and revocation.
- Budgets: index rebuild, concurrent readers and bytes inspected per request are bounded.

### 4.4 Size cap, retention, deletion

- Cap (64 MiB → keep 16 MiB): seal the current segment, copy the kept tail into a new segment
  (decrypt + re-encrypt off the loop), publish, delete the old segments.
- Archive moves sealed segments; purge deletes them.
- **Three different operations, documented separately:** archive (recoverable), logical deletion
  (gone from the app), erasure (RK destroyed). After erasure the recording is unreadable *through the
  app* at once; ciphertext copies in backups taken earlier, WAL pages and storage remanence remain
  until their retention (WAL checkpoint/truncate reduces it; SSD/CoW gives no physical guarantee). A
  **deletion journal** kept outside snapshots is re-applied after any restore, before access is
  served again.
- Rollback of the whole state to an older authentic copy (N5) is not detected in 3.8; detecting it
  would need a monotonic marker outside the volume. Stated as a limit.

### 4.5 Migration of existing recordings

- New segments from the first boot of 3.8. Existing plaintext files are converted in the background,
  under the session lease: closed sessions first, a live session only when it closes or at a writer
  restart (before the writer opens). Write new segment → fsync file and directory → record format in
  the row → delete plaintext. Sessions in `lost` state and archive files without a row are converted
  with an explicit "orphan" key row or reported, never silently dropped.
- Readers accept both formats until a session is marked migrated. Progress and errors in System
  health; any failure leaves the plaintext in place and retries.

## 5. Coordination: per-session lease and dataset manifest

- One in-process lease per sid serialises writer open, cap, migration, archive and purge.
- A backup takes a **coherent dataset generation**: it records, under the leases, the DB snapshot
  (`VACUUM INTO`), the keyring version and the committed (segment, watermark) of every session, then
  copies exactly those committed prefixes off the loop. The manifest binds them together.

## 6. Backups, snapshots and restore

- **One versioned container for every path** (local scheduled snapshot, download, manual and
  scheduled cloud/SFTP/FTPS, pre-restore safety copy): authenticated manifest, a random data key per
  snapshot, that key wrapped by SNK (local) and, for portable backups, also by a **recovery
  envelope** derived from the MK; the passphrase (scrypt) stays as an optional outer layer for
  downloads and remote uploads. Streaming with bounded memory and decompression limits (today's
  path builds the archive in memory).
- **Backups never contain the MK.** They contain the wrapped keyring. Restoring on the same host
  uses the host's MK; on a new host the operator mounts the recovered MK as the key file before
  the restore (or uses an offline CLI import that re-wraps to the new host's MK). The MK is never
  written to `restore-pending/`, headers, audit or markers.
- Restore verifies, **before any swap**: manifest, key ids, DB integrity, that every session row's
  key and segments are present and consistent; then swaps atomically, re-applies the deletion
  journal, then serves.
- Old (pre-3.8) backups: explicit import that converts on the way in, never leaving plaintext in
  staging.

## 7. The database

**Decision proposed: SQLCipher (whole-file, phase 2)**, through the `sqlcipher3` binding
(PyPI 0.6.5 has CPython 3.12 manylinux_2_28 wheels for x86_64 and aarch64, without provenance).
Gate before adoption: pinned hashes or our own reproducible build, an SBOM of the bundled SQLCipher,
SQLite and crypto backend, review of the native components (a Python scanner does not see them),
and smoke + cross-restore tests on amd64 and arm64. If the gate fails, the DB stays out of the
promise and the protection state says so.

Implementation notes: one adapter for gateway, CLI (`admin.py`), backup, restore and verify
(row factory and driver exceptions included); key before first access; check `cipher_version` and an
authenticated read; WAL kept; temp store in memory; migration with `sqlcipher_export` into a keyed
target under exclusivity, then schema, `user_version`, integrity, foreign-key and representative
query checks; no decrypted copy on disk at any step.

Field-level encryption with blind indexes is kept only as a fallback; its leaks (schema,
frequencies, equality) and its per-field rules are listed in the review.

## 8. Invariant (INV-14, to add with the code)

*For every asset declared protected, every persistent copy the gateway produces (including temp
files, snapshots and staging) needs the separately held key; the protection state and coverage are
visible. A missing, wrong or divergent key, an invalid envelope or a tampered committed area causes
a refusal before any mutation or disclosure. Every (key, nonce) pair is unique across all write
attempts, including interrupted ones. A reader accepts only a coherent segment set and its committed
prefix. Limits are explicit for legacy data, whole-state rollback, memory captures and existing
copies; until SQLCipher ships, the DB and WAL are outside this invariant.*

Acceptance tests are **gated by phase** (review V2-L1/V3-L1): in phase 1, protected recordings
and snapshots must not contain the plaintext marker or any key, while DB and WAL are expected to
still contain metadata markers. Summary (the full list is in the review): fixed vectors; crash and resume at every
header/record/index/commit boundary; parallel writers and clones after restore; counter limits;
missing/duplicate/reordered records; cross-sid/kind/gen swaps; stale index and header; downgrade;
byte-identical downloads; cap and migration concurrent with attach, resume, OSC 133, preview, range
download, search and redacted replay; markers absent from DB, WAL, temp, transcripts, archives and
pre-restore files, plus positive opening with the right key and refusal without it; crash, disk-full
and I/O errors during migration, cap, rotation, snapshot and restore; new-host recovery; deletions
re-applied before serving; multi-arch golden files and amd64↔arm64 cross-restore; a wrong key file
leaves the disk unchanged across two restarts.

## 9. Operations and performance

- `install.sh` and the production compose create `secrets/webterm_master_key` and mount it;
  `upgrade.sh` creates it for existing installations and runs the legacy → protected transition.
- System health: protection state per asset (recordings, snapshots, DB, signing key), key source,
  migration and re-wrap progress, recovery-kit status.
- Performance is measured, not promised: flush-to-visible latency, CPU, p95/p99 of tail and search,
  RSS, sparse-output sessions, cap and restore, on amd64 and arm64. Numbers go into this document
  after the gate.

## 10. Phasing

1. **3.8.0:** key hierarchy, manifest and boot contract; `WTX1` segments + migration; the unified
   backup/snapshot container; per-session lease and dataset manifest; deletion journal; protection
   state in System health; INV-14 for recordings and snapshots. The fleet signing key moves under
   the keyring (or keeps its passphrase) in the same release.
2. **3.8.x:** SQLCipher after its supply-chain gate; `vapid.key` and `setup-token` under the keyring.

## 11. Owner decisions (2026-11-22)

1. **New installations without an external key refuse to start**; the explicit opt-out
   `WEBTERM_KEY_IN_VOLUME=1` runs with "reduced protection" shown in System health.
2. **Production keeps the master key in a key file on the same host** (`/opt/webterm/secrets/`,
   mounted read-only): it protects copies of the data volume and of backups; protection against a
   copy of the whole host (key off-host, supplied at boot) stays an option documented for
   operators who need it.
3. **Recovery kit: both** an Owner export in the UI after re-auth (no-store, never by email) and a
   CLI export/verify for operators.
4. **Erasure wording accepted:** "unreadable through the app at once; copies in backups expire with
   their retention", with the deletion journal re-applied after any restore.

## 12. Normative details (v3, after the second review)

These rules close the review's open points. Where an earlier section is vaguer, this one wins.

### 12.1 `WTX1` generation format

- **KDF:** HKDF-SHA-256, salt = 32 zero bytes, `info` = ASCII label ‖ 0x00 ‖ kind (1 B) ‖ gen_id
  (16 B). Labels: `wt/v1/hdr`, `wt/v1/rec`, `wt/v1/idx`. Three independent keys per generation.
- **Header** (fixed 64 B, immutable, never rewritten): `"WTX1"` | ver u8 = 1 | kind u8 | reserved
  u16 = 0 | gen_id 16 B | sid 16 B | created u64 LE (unix ms) | reserved 16 B = 0 ‖ followed by
  `hdr_mac` = HMAC-SHA-256(K_hdr, header 64 B) (32 B). No AEAD is used for the header, so no nonce
  is spent on it.
- **Record:** `type u8` (1 = DATA, 2 = SEAL) | `len u32 LE` (DATA: 1..65 536; SEAL: 48) | `seq u32
  LE` | ciphertext (`len` bytes) | tag 16 B. Cipher AES-256-GCM under K_rec; nonce = 8 zero bytes ‖
  seq as u32 big-endian; AAD = `hdr_mac` ‖ type ‖ len ‖ seq. `seq` starts at 0 and increases by 1
  for every record of either type; readers require exact succession.
- **Limits:** at most 1 048 576 DATA records and 64 GiB of plaintext per generation (far above the
  64 MiB cap, so in practice a generation ends by cap or writer restart); the writer starts a new
  generation at 90 % of either limit and refuses to write past it.
- **SEAL:** written at most once, at `seq = data_count`, plaintext = data_count u64 ‖ plain_len u64
  ‖ SHA-256 over the concatenated DATA tags (32 B). No byte may follow a SEAL. A generation that
  ended by crash is **never sealed afterwards**: its readable prefix is recorded in the descriptor
  as `recovered` (§12.3) and, if it must stay, copied into a new generation by the next cap.
- **Uniqueness:** `gen_id` = 16 bytes from `os.urandom`; the file is created with `O_CREAT|O_EXCL`
  under a name containing the gen_id, after the gen_id is reserved in the descriptor. A collision
  (or an orphan file with that name) aborts and retries with a new id. A clone of a VM with RAM can
  still repeat randomness: stated as a limit (N1-class capture).
- **Index** (`.idx`, a cache): entries (seq u32, logical offset u64, file offset u64), authenticated
  with HMAC-SHA-256 under K_idx over (gen_id, entries, data_count); readers verify it against the
  descriptor and the records they return, and rebuild by a bounded length scan when it is missing
  or stale.
- **Test vectors** (fixed RK, gen_id, plaintexts → exact bytes) are part of the first PR.
- **Version 2 (compressed records, 3.8 rc6):** the same file with header `ver = 2` and deflate
  records; normative in §12.11.14. Readers accept version 1 forever.
- **Implementation notes (first PR, `gateway/app/txformat.py`):** the AAD's record fields are the
  9 record-header bytes exactly as written (type u8, len u32 LE, seq u32 LE). SEAL integers are
  u64 LE; a generation with zero DATA records is valid and sealed with count 0, length 0 and
  SHA-256 of the empty string. Physical length = 96 + Σ(25 + len) over DATA, + 73 once sealed.
  Kinds: 1 = `.out`, 2 = `.cast`; any other value is refused. Index file: `"WTI1"` | ver u8 = 1 |
  kind u8 | reserved u16 = 0 | gen_id 16 B | data_count u64 LE | n u32 LE | n × (seq u32,
  logical offset u64, file offset u64, all LE) | HMAC-SHA-256(K_idx, all bytes before); entries
  strictly ascending, below the watermark, with file offset = 96 + logical offset + 25 × seq.
  Vectors: Appendix "Test vectors (v1)".
- **Writer and budgets (PR1 review fixes):** `Writer` has a single owner: append / write / seal
  take a non-blocking lock, so a concurrent or re-entrant call (e.g. from the file object's
  `write`) is refused with `busy` before any encryption; each seq is reserved before it is
  encrypted, and any failure after a reservation breaks the writer for good. `write()` on the
  file object must return exactly the buffer length; `None`, a short count, a non-int or an
  exception is an ambiguous write: the writer is broken and its counters stay at the last fully
  written record (the integration abandons the generation and keeps only the last durable
  watermark). The record encoder is private. Budgets: `Reader.read_all(max_bytes=…)` has no
  default; `verify_full` stops as soon as the generation exceeds the descriptor's expected
  count / plain length / physical length; `verify_index` refuses more than `max_entries`
  (default 65 536) by size before copying or MAC-ing; types and sizes are checked before any
  copy, and `bool` is never accepted as an integer.

### 12.2 Key manifest, bootstrap and boot

- The keyring lives in **one file**, `DATA_DIR/keys.wtk`, not in the database (the SQLCipher key
  cannot live inside the database it opens). Content: installation id, epoch u64, MK ids it accepts,
  envelopes (`FK_legacy`, `FK`, `DBK`, `KWK`-checks), each envelope = AES-256 key wrap with padding
  (RFC 5649, deterministic, no caller nonce) under KWK, with a type tag; the whole file is
  authenticated by HMAC-SHA-256 under `K_man = HKDF(MK, "wt/v1/manifest")` (a key used for nothing
  else). Per-session RKs stay in the `session_keys` table, wrapped the same way; their binding to
  the session is the descriptor MAC (§12.3).
- **Encodings (first PR, `gateway/app/keyring.py`; draft until §12.8 contracts 1 and 6 are
  closed, nothing is written to disk yet):** MK-level and KWK-level derivations use the §12.1 HKDF
  with `info` = label ‖ 0x00 (`K_man` "wt/v1/manifest", `K_mw` "wt/v1/mkwrap", `K_desc`
  "wt/v1/desc", journal "wt/v1/erase"). Key id = HMAC-SHA-256(key, "id")[:16] (the MK id of §3.2,
  also used for wrapping keys). Envelope = ver u8 = 1 | type u8 | kek_id 16 B | wlen u16 LE = 64 |
  AES-KWP(KEK, ver ‖ type ‖ kek_id ‖ key 32 B); the inner copy binds type and wrapping key, so a
  relabelled or moved envelope fails to unwrap. Types: 1 KWK, 2 SNK (under `K_mw`), 3 FK_legacy,
  4 FK, 5 DBK, 6 RK (under KWK). Manifest = `"WTKM"` | ver u8 = 1 | 3 reserved zero bytes |
  installation id 16 B | epoch u64 LE (≥ 1) | current MK id 16 B | n u8 + retired MK ids
  (strictly ascending, ≤ 64) | n u8 + (len u16 LE ‖ envelope) strictly ascending by type, one per
  type, KWK required, RK forbidden (≤ 16) | HMAC-SHA-256(K_man, all bytes before); at most 16 KiB.
  Decoding compares the MK id first (a wrong key is reported as such), then the MAC, then parses
  strictly (trailing bytes, order, reserved bits refused). The manifest does not yet carry
  migration or format state (§3.2 lists them); that is part of contract 6.
- **Opening (PR1 review fixes):** the only public way to open the manifest is
  `open_keyring_bytes(blob, mk, profile)`: size/type gate → MK id → MAC → strict parse → envelope
  types checked against a `Profile` (required types present; any type outside `allowed`, even
  authentic, is refused) → unwrap of every envelope. The structural parser is private
  (`_parse_manifest_unauthenticated`). Profile `v1` requires KWK and allows SNK, FK_legacy, FK
  and DBK; later phases declare their own profiles. Key bytes never appear in `repr`.
- **Publication:** write `keys.wtk.tmp` (O_EXCL, 0600, O_NOFOLLOW), fsync, rename over `keys.wtk`,
  fsync the directory. One file = one atomic switch; the epoch increases on every change.
- **Routine MK rotation (v4, review V3-H1):** KWK, SNK and the keys derived from KWK (`K_desc`,
  the journal key) are random and **stable**; only their wrapping under `K_mw` and the manifest MAC
  depend on the MK. Rotating the MK therefore publishes **one** new `keys.wtk` (new epoch) with the
  same stable keys re-wrapped under the new MK; descriptors, `session_keys` and the journal do not
  change. Boot needs exactly one MK: the one whose id the current `keys.wtk` names. A crash leaves
  the old or the new file, never a mix. Old MK ids stay listed in the recovery-kit inventory for as
  long as backups made under them are retained.
- **Rotating KWK itself** (after a suspected compromise of the stable keys) is a separate, offline
  maintenance protocol with its own design, out of scope for 3.8.0.
- **Boot order** (before `db.connect`, before any writer): take the **process lock**
  (`fcntl.flock` on `DATA_DIR/.lock`, exclusive, non-blocking: a second process refuses) → resolve
  the key source → verify `keys.wtk` (MAC, MK id, unwrap of every envelope, an open probe of the DB
  in phase 2) → only then schema, migrations and writers.
  - `keys.wtk` absent and the data directory empty → bootstrap.
  - `keys.wtk` absent and data present → refused, except the one declared legacy migration (a 3.7
    volume: `data/secret` present, no `keys.wtk`, format markers all legacy).
  - A source that is **explicitly configured** (`WEBTERM_MASTER_KEY_FILE` or `WEBTERM_MASTER_KEY`
    set) but missing or invalid → refused. The default path (`/run/secrets/webterm_master_key`) only
    counts as configured once a `keys.wtk` exists that expects an external key; a migrated volume
    never falls back to the in-volume key.
- Every Fernet value written from 3.8 carries a version prefix naming its key (`FK` or
  `FK_legacy`); the migration re-encrypts every producer's values (hosts, connections, deploy keys,
  TOTP, SMTP, cloud, agent CA) and the forward-token HMAC moves to a key derived from `FK`.

### 12.3 Descriptors and commit

- Each (sid, kind) has a **descriptor** in the database: version u64, list of generations
  `{gen_id, state live|sealed|recovered, data_count, plain_len, phys_len, hdr_mac}`, the hash of the
  session's wrapped RK, authenticated with HMAC-SHA-256 under `K_desc = HKDF(KWK, "wt/v1/desc")`
  over (installation id, sid, kind, everything above).
- **Encoding (first PR, `gateway/app/txdesc.py`; draft until §12.8 contract 1 is closed):**
  `"WTD1"` | ver u8 = 1 | kind u8 | reserved u16 = 0 | installation id 16 B | sid 16 B (the uuid4
  bytes) | version u64 LE | SHA-256 of the wrapped-RK envelope | n u16 LE (≤ 4096) | n ×
  (gen_id 16 B | state u8: 1 live, 2 sealed, 3 recovered | data_count u64 | plain_len u64 |
  phys_len u64 | hdr_mac 32 B) | HMAC-SHA-256(K_desc, all bytes before). The list is in recording
  order; gen_ids unique; at most one `live`, and only last; phys_len is the committed prefix for
  live and recovered, the whole file with its SEAL for sealed. The decoder also checks the
  expected installation, sid and kind and the RK envelope: `rk_envelope` is a required
  argument, must be an RK envelope, and its hash must match before the generation list is
  parsed (an authentic RK envelope of another session under the same KWK would unwrap fine).
- **Commit order per checkpoint:** append records to `.out` and `.cast` → fsync both → one DB
  transaction that updates both descriptors (`data_count` = exclusive watermark) **and** the
  upstream agent offset. A reader trusts exactly the committed prefix: bytes after it are ignored,
  even if they authenticate; inside it, a short file, a bad tag or a gap is corruption.
- Range reads guarantee the records they return plus the descriptor; the seal (sealed generations)
  or the watermark (live) guarantees completeness of the whole generation.
- Detection limits: a MAC stops edits, not the replay of an older authentic descriptor together
  with older files (whole-state rollback, N5); a monotonic epoch in `keys.wtk` catches a database
  rolled back alone against a newer key file, nothing more.

### 12.4 Concurrency, backup boundary, restore

- Cross-process exclusivity: the boot lock (§12.2). In process, one async **commit barrier** that
  every checkpoint takes for its fsync + DB transaction.
- **Backup boundary:** take the barrier (milliseconds), `VACUUM INTO` the DB, read all descriptors,
  **pin** the listed generations (cap, archive and purge defer unlinking pinned files), release the
  barrier, then copy exactly the committed prefixes off the loop, then unpin. No long lease blocks a
  live terminal.
- **Restore** builds the complete new state in `DATA_DIR/.restore/<epoch>/` (DB, keys.wtk check,
  generations), verifies manifest, key ids, DB integrity and every descriptor against its files,
  applies the erasure journal (§12.5), then switches with a resumable rename journal at the next
  boot (each step idempotent; a crash resumes or rolls back, never a half state). A backup without
  recordings restores with recordings marked "not in this backup"; a pair where `.out` is migrated
  and `.cast` is not is migrated together before the switch; orphans are listed in System health.

### 12.5 Erasure journal

- Order of an erasure: append a tombstone (sid, installation id, monotonic erasure number, time; no
  personal data) to `DATA_DIR/erasures.wtj` (HMAC-chained under `HKDF(KWK, "wt/v1/erase")`, fsync)
  → revoke share and replay links, close open readers of that session (exports already started are
  cut at the next record) and drop caches → destroy the wrapped RK.
- The journal is copied into **every** backup and, when an off-host backup destination is
  configured, also written there as its own small object after each erasure.
- A restore applies the freshest journal it can find (volume, backup, destination). When the
  backup is older than the newest erasure it can see, those erasures are re-applied before access.
  When no source newer than the backup is reachable (restore from a downloaded file on a new host),
  the restore stays in staging until an Owner confirms "erasures after <backup date> cannot be
  re-applied"; the confirmation is audited.

### 12.6 Snapshot container

*Sketch; the normative bytes and rules are §12.10 (where they differ, §12.10 wins: the portable
envelope is keyed by `HKDF(MK, "wt/v1/portable")`, AAD uses the header MAC, and the passphrase is
mandatory for every archive that leaves the host).*

- Header (magic, version, installation id, MK id, created, flags), a random snapshot key wrapped by
  `SNK` (local) and, for portable copies, by the historical **MK id** recorded in the header
  (recovery uses the recovery kit for that MK; kits list every MK id still needed by retained
  backups). No independent recovery key: one root of trust, documented.
- Chunked AES-256-GCM (1 MiB chunks, nonce = chunk counter, AAD = header hash ‖ counter ‖ final
  flag), a final chunk with count and total length; truncated or reordered streams fail.
- The scrypt passphrase layer is required for downloads, optional for configured remote
  destinations (their credentials are a second factor), with bounded scrypt parameters on input.
- The local snapshot is "protected" only when the MK is outside the volume (§2 table).

### 12.7 First pull request (infrastructure, nothing user-visible)

`keys.py` (key manifest, sources, boot contract, process lock, rotation skeleton), `txformat.py`
(the §12.1 codec with test vectors, no writer wired in), descriptor schema + MAC, commit barrier
and pinning API, INV-14 text with its phase matrix, and the contract tests: wrong key twice leaves
the disk byte-identical; crash at every publication point; vectors; succession, seal and watermark
rules. Writers, migration, backups and the protection promise stay **inactive** until the next PRs
pass their own gates.

### 12.8 Open contracts before any writer is enabled (review v3)

Notes from the PR1 code review: any concurrent or re-entrant writer call breaks the writer for good
(the generation ends, a new one starts); `encode_manifest` refuses a manifest its profile would not
open; contract 1 must also prove that every Writer starts on a fresh (RK, kind, gen_id), since the
codec restarts at seq 0; request-path callers pass the descriptor's data_count, plain_len and
phys_len to `verify_full` as budgets.

The first PR ships the codec and internal types only. These contracts must be written here and
reviewed before the PR that turns writers, migration, backup or erasure on:

1. **Publication (V3-H2):** private reservation of a generation (not visible to readers) → create
   with `O_EXCL` → fsync file and directory → publish the authenticated descriptor and the upstream
   offset in one transaction; exact canonical encoding and list order; at most one live generation
   per kind; `phys_len` per state (SEAL included once sealed); a recovery table for every
   interruption point; the rollback guarantee limited to "across a key-manifest epoch change"
   unless a per-commit monotonic marker outside the restorable set is added. *Descriptor part
   designed in §12.11.1 (PR5, under review).*
2. **Range vs full integrity (V3-H3):** a range read is served only through an authentic index bound
   to the exact descriptor, or after a verified parse of the needed prefix within a budget; a full
   integrity check (all records, SEAL, size) is a separate operation (System health, backup,
   restore); rules for `recovered` generations and for a live prefix inside a backup. *Designed in §12.11.2.*
3. **Erasure continuity (V3-H4):** a journal head attested off-volume, backups bound to the head
   they contain, continuity checks, tombstones re-applied at every boot before readers; without
   proof of continuity, the recordings that could be affected stay quarantined; an Owner "recover
   anyway" is a recovery mode with the erasure guarantee suspended, recent re-auth, restricted
   access and audit. *Designed in §12.11.4.*
4. **Snapshot container bytes (V3-M1):** per-envelope algorithm and purpose key, canonical AAD,
   nonce and strict counter, frame and decompression limits, single final frame, new key on retry
   after an ambiguous write; the passphrase is mandatory for downloads and for any remote profile
   that promises "two secrets". *Written in §12.10 (PR3).*
5. **Backup snapshot coherence (V3-M2):** descriptors and keyring read from the same snapshot as the
   DB; the list of mutations that take the barrier; pins on immutable references (fds), released
   only after the worker really finished; all I/O off the loop with budgets. *Designed in
   §12.11.3.*
6. **Boot inventory (V3-M3):** accepted artefacts for bootstrap, lock taken without changing the
   classification, leftover `keys.wtk.tmp` handled, `fstat` on the same fd, regular file, no
   symlinks, canonical encodings and size limits for manifest, envelopes and descriptors; the
   wrong-key refusal also with a restore in staging. *Written in §12.9 (PR2), together with the
   key-manifest part of contract 1; the descriptor part of contract 1 stays open. The boot is not
   wired until the §12.9 "Wiring checklist" is closed (preflight before ensure_dirs/restore,
   3.7 staged restore, FK_legacy proven on real data, FK vs FK_legacy selection, legacy raw-key
   copies, backup/restore on `keys.wtk`).*

### 12.9 Boot and key-manifest publication (PR2)

Normative. Closes contract 6 and the key-manifest part of contract 1 (§12.8). Implemented in
`gateway/app/keys.py`, tested in `tests/keys_test.py`. **Wired into the real boot in PR4**
through `gateway/app/bootkeys.py` (`prepare()`, first step of `main.lifespan`), before anything
that mutates `DATA_DIR` (the clean-up in `config.ensure_dirs()`, the staged-restore apply), before
the vault and before `db.connect`; tested end to end in `tests/boot_keys_test.py`. See the
*Wiring checklist* and its *Status (PR4)* at the end of this section.

**Order.** Lock → inventory → key source → open or create the keyring → (later PRs) restore apply,
schema, writers. Every step before "open" only reads; a refusal at any of them leaves the data
directory as it was (see *Guarantee*).

**Process lock.** `DATA_DIR` is opened once (`O_RDONLY|O_DIRECTORY`; the path itself is the
operator's, already resolved by `config`), and every later name is reached relative to that
descriptor. The lock file is `DATA_DIR/.lock`, opened `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode
0600, never truncated and never written; `fstat` on that fd must show a regular file, otherwise
refuse. `fcntl.flock(LOCK_EX|LOCK_NB)`; if it is taken, refuse ("another process holds the data
directory"); never wait, never remove the file. The lock is held for the life of the process (the
lock object keeps both fds open) and is released only by process exit. `.lock` belongs to the
tolerated set below, so taking the lock cannot change the classification.

- **Trust domain.** `flock` excludes only processes that use the same inode and follow the
  protocol: whoever can write `DATA_DIR` can unlink or replace `.lock`, and a second `open` then
  locks another inode. `DATA_DIR` and its ancestors are therefore a trust domain: no other user
  may write them, and no 3.7 process may run against the same volume. Checked at lock time, on
  the fds (refuse, never repair): `fstat(DATA_DIR)` owner = effective uid or root and
  `mode & 0o022 == 0` (`data-dir-bad-owner`, `data-dir-bad-mode`); the same for `.lock`
  (`lock-bad-owner`, `lock-bad-mode`). The ancestors are the operator's (the container image
  creates `/data` 0755 owned by the service user). This does not exclude an actor who is allowed
  to rewrite the volume; it makes an accidental second writer fail loudly.
- **`.lock` is never deleted** — not by boot, restore, backup, clean-up or an operator procedure.
  Deleting it while a process holds it is exactly the race above.
- **Supported filesystems:** local filesystems with working BSD `flock` (ext4, xfs, btrfs, zfs,
  overlayfs on those; a Docker named volume is one of them). NFS and other network or FUSE
  filesystems are not supported for `DATA_DIR`: `flock` there may be emulated per client or be a
  no-op, and the single-writer guarantee would silently disappear.

**Inventory.** The top level of `DATA_DIR` is listed without following symlinks (`lstat`
semantics). Entries are sorted into:

| Group | Entries | Rule |
|---|---|---|
| tolerated | `.lock` and `.maint.lock` (regular files), `lost+found` (directory, content not inspected: it is filesystem metadata and may be unreadable), `transcripts/` that is empty or holds only an empty `arhiva/` (what `config.ensure_dirs` creates before boot) | never change the class |
| key artefacts | `secret` (3.7 key), `keys.wtk`, `keys.wtk.tmp`, `master.key`, `master.key.tmp`, `migrating.wtm` (migration intent), `migrating.wtm.tmp` | each must be a regular file (a symlink, directory, FIFO… → `ambiguous`); `secret` must be exactly 32 bytes |
| staged restore | `restore-pending/` + `.restore-flag` (3.7 mechanism), `.restore/` (3.8, §12.4) | reported as `staged_restore`; never read, applied or removed by PR2 code |
| new-format markers | `erasures.wtj`, `.restore/`, any other top-level name of the reserved `.wt*` family (`*.wtk`, `*.wtj`, `*.wtx`, `*.wtd`…; only `migrating.wtm` is exempt, and only as the pre-commit/migration marker), and under `transcripts/` (its top level and one level of subdirectories such as `arhiva/`) any name ending in `.wtx`, `.wtd`, `.idx` or of the `.wt*` family | data that only exists once a `keys.wtk` exists. 3.7 never writes these names (its snapshots `*.wtsnap` live in `backups/`, not at the top level). A directory in the scanned set that cannot be opened or listed counts as a marker (absence not proven) → refuse |

**The reserved namespace has one definition**, in `keys.py`: `RESERVED_TOP_NAMES`, the `.wt*`
family, `TRANSCRIPT_MARKER_EXT`, `RESERVED_DIR = "transcripts"` and `RESERVED_SCAN_DEPTH = 1`,
behind `is_reserved_name(name, where)` and `find_reserved(dir_fd, exempt)`. The inventory uses it
now; the 3.8 writers, the cap and restore must import it rather than restate it, so nothing can
write a name the inventory does not see. **Supported depth:** the top level of `DATA_DIR`, the top
level of `transcripts/` and one level of subdirectories below it. The storage format creates
nothing deeper; a writer that needs more must raise `RESERVED_SCAN_DEPTH` (and the tests) first.
A reserved name deeper than that is not inspected (tested, so the limit is explicit).
| data | everything else | — |

Classes, first match wins:

1. `protected`: `keys.wtk` is present. Sub-state `in_volume` when `master.key` is present,
   `migrating` when `migrating.wtm` is present (the migration's last steps, below); if `secret` is
   also present, `secret_leftover`. `secret` + `keys.wtk` **without** `migrating.wtm` is not a
   state the migration produces → `ambiguous`.
2. `ambiguous`: no `keys.wtk`, and a new-format marker is present. This scan runs **before** the
   pre-commit exception below, with only `migrating.wtm` exempt (the other artefacts legitimately
   present in that state — `secret`, `keys.wtk.tmp`, `master.key*` for in-volume, `.lock` — are
   not in the namespace). A restore-mixed set (`secret` + marker + tmp + a WTX1 segment or a new
   journal) is refused, never migrated (tested with `transcripts/record.wtx`).
3. `ambiguous`: no `keys.wtk` and `migrating.wtm` present ("migration published but keys.wtk
   missing"), **except** the structurally matching pre-commit state: `secret`, `migrating.wtm` and a
   `keys.wtk.tmp` whose SHA-256 equals the marker's manifest digest, and the marker's secret digest
   equals `secret` → `legacy-3.7` with `migrating` (below). These digests are unauthenticated:
   they only select the class; the migration authenticates the tmp with the MK before any write.
4. `legacy-3.7`: no `keys.wtk`, `secret` present (anything else may be present: DB, transcripts,
   keys, a 3.7 `restore-pending/`).
5. `empty`: nothing outside the tolerated set, `keys.wtk.tmp`, `master.key.tmp` and `master.key`
   (the last three are leftovers of an interrupted bootstrap).
6. `ambiguous`: anything else (data without `secret`, a staged restore without any key, a
   non-regular key artefact). **Refuse**, naming the first offending entry.

**Key sources.** Read from the environment; a variable counts as *set* only when it is non-empty
after stripping whitespace (compose passes `${VAR:-}` as present-and-empty). The strip only
decides *set*: the value used is the original one (a `WEBTERM_MASTER_KEY` with spaces, a CR or a
second newline is refused like the same bytes in a file; a `WEBTERM_MASTER_KEY_FILE` path is not
trimmed either).

| Source | Name in `ProtectionState.source` | Configured when |
|---|---|---|
| `WEBTERM_MASTER_KEY_FILE` (a path) | `file` | set |
| `WEBTERM_MASTER_KEY` (the base64 value; warned: visible in container metadata) | `env` | set |
| `WEBTERM_KEY_IN_VOLUME=1` → `DATA_DIR/master.key` | `volume` | set to `1` (`0` = unset, any other value refused) |
| `/run/secrets/webterm_master_key` | `default-file` | the class is `protected` without `master.key` (the manifest expects an external key), **or** the file exists |

- Exactly one source may be configured. `file` + `env`, or `volume` + any external source → refuse
  ("conflicting key sources"). (Stricter than "precedence": a second configured source is an
  operator error, and guessing which one wins is how a key gets silently replaced.) When no
  explicit source is set, the default path is consulted. The default path is a **fallback**, not
  a configured source: with `WEBTERM_MASTER_KEY_FILE` or `WEBTERM_MASTER_KEY` set, a file at the
  default path is not read and is not a conflict (tested).
- **A key file must not be inside the data tree** (`file`, `default-file`, and the new file of a
  rotation). The location is decided on the **opened file**, not on a second resolution of its
  path: the path is walked from `/` one component at a time, each directory opened with
  `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` relative to the previous fd (pinned), and the key file is
  opened relative to the last one with `O_NOFOLLOW`. The `(st_dev, st_ino)` of every pinned
  directory is compared with the `DATA_DIR` fd's; a match → refuse with `key-in-data-dir`
  ("…is inside the data directory; use `WEBTERM_KEY_IN_VOLUME=1` explicitly"). The same fds are
  then read, so a parent swapped between read and check cannot change the verdict (tested).
  This also catches `DATA_DIR` seen through a bind mount at another path.
  - **Symlink policy: no symlink anywhere in the key path** (an intermediate symlink → `symlink`;
    an intermediate non-directory → `not-regular`; a `..` component → `unreadable`; `ENOENT` on
    any component → `missing`). Docker secrets (`/run/secrets/…`) are bind mounts, not symlinks,
    and pass. Not supported: a key path through `/var/run` (a symlink to `/run`) or a Kubernetes
    secret volume (its `..data` links); point the variable at the real path.
  - **Residual:** a hardlink or a copy of the key file inside the volume, a subdirectory of the
    volume mounted separately elsewhere, or a mount that puts the same storage under two unrelated
    trees are not detectable from here. The real separation is the operator's mount configuration
    (the key on a different mount from the data volume, excluded from every capture of it).
    `ProtectionState.key_location` is therefore
  `external (not verified off-host)` for a file source, `environment` for `env`, `in-volume` for
  `volume`.
- `master.key` present with `WEBTERM_KEY_IN_VOLUME` unset, or with an external source set →
  refuse. `WEBTERM_KEY_IN_VOLUME=1` on a `protected` volume without `master.key` → refuse (a key is
  never generated when a `keys.wtk` exists).
- A configured source that is missing or invalid → refuse. The default path that does not exist on
  an `empty` or `legacy-3.7` volume is "not configured" (an `ENOENT` on `open`, nothing else); a
  default file that exists is configured and must be valid.
- **Reading a key file** (`file`, `default-file`, `volume`; external files through the pinned
  walk above, `master.key` relative to the `DATA_DIR` fd): `open(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|
  O_CLOEXEC)` (a symlink as the final component, or a FIFO, cannot block or redirect); `fstat` on
  that same fd: regular file, owner = effective uid or root, `mode & 0o077 == 0` (neither readable
  nor writable by group/others), size ≤ 256 bytes; then read from that fd at most 257 bytes.
- **Encoding** (file and `WEBTERM_MASTER_KEY` alike): standard base64 with padding, exactly 44
  characters that decode to exactly 32 bytes and re-encode to the same 44 characters (canonical:
  no URL alphabet, no spaces, no unused bits); one trailing `\n` is tolerated, nothing else.
- The key value is never logged and never part of an error: errors carry the source name and a
  reason code (`missing`, `symlink`, `not-regular`, `bad-owner`, `bad-mode`, `too-large`,
  `bad-encoding`, `conflict`, `no-source`, `unreadable`, `key-in-data-dir`).

**Decision table** (after lock and inventory):

| Class | No source | Valid source, MK matches / n.a. | Source configured but invalid / MK mismatch |
|---|---|---|---|
| `empty` | refuse (new installs need an external key or `WEBTERM_KEY_IN_VOLUME=1`) | bootstrap | refuse |
| `legacy-3.7` | start in **legacy** state (3.7 key, nothing written) | migrate (below) | refuse |
| `protected` | refuse (never fall back to `secret` or to another source) | open | refuse |
| `ambiguous` | refuse | refuse | refuse |

**Reading `keys.wtk`.** `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, `fstat` on the same fd: regular file,
size ≤ 16 KiB (`MAN_MAX_LEN`); then `keyring.open_keyring_bytes(blob, MK, PROFILE_V1)` (MK id, MAC,
strict parse, profile, unwrap of every envelope). Its mode is not checked: it holds nothing usable
without the MK.

**Publication of `keys.wtk`** (`publish_manifest`, only after the MK has been verified, under the
lock):

1. The new bytes must open with the MK they are published for (`open_keyring_bytes`); with a
   predecessor, the installation id must be the same and the epoch strictly greater; without one,
   `keys.wtk` must not exist.
2. A leftover `keys.wtk.tmp` is unlinked (it is never read: `keys.wtk` is the only authority).
3. Create `keys.wtk.tmp` with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, mode 0600; write
   every byte (a short write loops; a zero or failed write aborts), `fsync`, close.
4. `rename(keys.wtk.tmp, keys.wtk)` (same directory fd).
5. `fsync` the directory.
6. Read `keys.wtk` back through the reader above and require the same bytes, then open it.

| Interrupted | On disk at next boot | Next boot |
|---|---|---|
| before step 3 | old `keys.wtk` (or none), maybe an old tmp | old state; tmp ignored, removed by the next publication |
| during / after step 3 | old `keys.wtk` (or none) + tmp (partial or whole) | same as above |
| after step 4, before 5 | either old + tmp or new (the rename may not be durable) | old or new, each opens with its own MK |
| after step 5 | new | new |

The process lock makes the sequence single-writer; the epoch never goes backwards, because every
publication reads its predecessor through the authenticated opener.

**Outcomes of a refusal** (`BootRefused.kind`; every raw `OSError` from a publication is wrapped
as reason `io-error` with the errno name):

| `kind` | When | On disk | Next boot (right key) |
|---|---|---|---|
| `invalid-key` | preflight: lock, inventory, key source, wrong key, manifest/marker checks, before the first write | unchanged (`.lock` may have been created) — the *Guarantee* below applies | same refusal until the cause is fixed |
| `preflight-io` | a raw `OSError` during preflight (`fstat`, listing or `stat` in the inventory, `flock` other than "taken"), normalised by `boot()` as reason `io-error` with the errno name | unchanged (`.lock` may have been created) — the *Guarantee* applies | same refusal until the I/O problem is fixed |
| `operation-incomplete` | a publication started and failed **before** `keys.wtk`'s rename (unlinking an old tmp, open, write, close, fsync of the tmp, rename; also `master.key` and `migrating.wtm`, which are sub-steps before the manifest) | a tmp may remain; `master.key` / `migrating.wtm` may have been published | recovers: class unchanged (`empty` / `legacy-3.7`, possibly the proven pre-commit state) and the operation runs again |
| `commit-unknown` | `keys.wtk`'s rename happened (this boot or an earlier one) and a later step failed: dir fsync, read-back, re-open, legacy-secret or marker removal, or the dir fsync barrier on resume | the new `keys.wtk` is visible; its durability is unknown | **never undo** the rename; the next boot re-verifies (opens `keys.wtk`, finishes the migration) |

The byte-identical guarantee covers `invalid-key` and `preflight-io` only.

**Bootstrap (`empty`).** With `volume`: reuse a valid leftover `master.key` (same reader as an
external file), otherwise generate 32 random bytes and publish them exactly like `keys.wtk`
(`master.key.tmp`, `O_EXCL|O_NOFOLLOW`, 0600, fsync, rename, fsync dir) **before** the manifest. Then
generate installation id (16 B), KWK, SNK and FK (random), publish epoch 1 with envelopes KWK, SNK
(under `K_mw`) and FK (under KWK), and re-open it from disk. A crash before the manifest's rename
leaves an `empty` volume (with leftovers) and the next boot bootstraps again, reusing `master.key`.

**Legacy migration (`legacy-3.7` + a valid source).** Order:

1. Read `secret` (`O_NOFOLLOW`, `fstat`: regular, exactly 32 bytes); it becomes `FK_legacy`.
2. With `volume`: `master.key` as in bootstrap.
3. Build epoch 1 with KWK, SNK, FK_legacy (= `secret`) and FK; write and fsync `keys.wtk.tmp`
   (publication steps 2–3).
4. **Intent marker.** Publish `migrating.wtm` atomically (`migrating.wtm.tmp`, `O_EXCL`, 0600,
   fsync, rename, fsync dir — this dir fsync also makes the `keys.wtk.tmp` entry durable). Content,
   100 bytes: `"WTM1"` ‖ installation id (16) ‖ MK id (16) ‖ SHA-256(`"wt/v1/migrate-secret\0"` ‖
   `secret`) ‖ SHA-256(manifest bytes). Digests only; the key never appears.
5. `rename(keys.wtk.tmp, keys.wtk)`, fsync dir, read back, re-open with the MK.
6. Require `fk_legacy == secret` (constant time) and the marker to name this manifest
   (installation id, MK id, manifest digest) and this `secret`.
7. **fsync the directory, then** unlink `secret`, then fsync the directory again. A failure
   **before the unlink** (the barrier fsync, the unlink itself) keeps `secret` and the boot refuses
   (`commit-unknown`). A failure of the fsync **after** the unlink also refuses (`commit-unknown`),
   but the durability of the unlink is unknown: `secret` may or may not come back after a power
   loss. Both are safe because the manifest was already synced and `migrating.wtm` is still there:
   the next boot opens `keys.wtk` and the marker drives the resume (steps 7–8 again, or only 8).
8. fsync the directory (the absence of `secret` is durable), unlink `migrating.wtm`, fsync.

The first fsync of step 7 exists for the resume path: after a crash between the rename and its
directory fsync, a restart without power loss sees the new `keys.wtk` in the page cache and could
otherwise delete the only copy of the legacy key before the manifest is durable.

| Interrupted | On disk / class at next boot | Next boot with the right MK | With a wrong / no MK |
|---|---|---|---|
| before 4 (or inside 4, before the marker's rename) | `legacy-3.7`, `secret` intact, maybe tmps | migrates again (a leftover `master.key` is reused) | refuse (wrong) / legacy (no source) |
| after 4, before 5's rename (or the rename not durable) | `secret` + `migrating.wtm` + `keys.wtk.tmp` matching the marker → `legacy-3.7`, `migrating` (pre-commit) | **authenticated resume**, before any write: `keys.wtk.tmp` is opened with the supplied MK (`open_keyring_bytes`: MK id, MAC, profile, unwrap); it must carry the marker's installation id and MK id (= id of the supplied MK), epoch 1, no retired ids, its SHA-256 must equal the marker's digest and its `FK_legacy` must equal `secret` (and the marker's secret digest). Then **exactly that blob** is published: the same fd that re-reads it (same bytes) is fsynced, renamed to `keys.wtk`, dir fsync, read back. No new keyring is generated and neither the marker nor the tmp is removed before the commit, so a crash anywhere leaves this state or step 5's | refuse (`wrong-key` / `migration-unfinished`): never back to the legacy state. A tmp that does not authenticate with the MK the marker names, or any mismatch above → `migration-proof-invalid` (e.g. a marker whose MK id was edited: tested), nothing written |
| after 5, before 7's unlink | `protected` + `migrating` + `secret_leftover` | opens, checks marker and `fk_legacy == secret`, then steps 7–8 | refuse; nothing changes |
| after 7's unlink, before 8's | `protected` + `migrating` | opens, checks the marker, step 8 | refuse |
| after 8 | `protected` | opens | refuse |
| `keys.wtk` lost after 5 (deleted, partial restore) while `migrating.wtm` remains | `ambiguous` ("migration published but keys.wtk missing") | refuse | refuse |

If `secret_leftover` and the opened `fk_legacy` differs from `secret` (or `FK_legacy` is absent,
or the marker's secret digest differs), boot refuses: two different legacy keys mean someone else
wrote one of them. A marker that names another installation, MK id or manifest → refuse
(`migration-marker-mismatch`). A `protected` volume never reads `secret` as a key. Rotation is
refused while `migrating.wtm` or `secret` remains.

**Residual (H2).** The marker defeats the loss of `keys.wtk` alone. Someone who rolls back the
whole volume — `keys.wtk`, `migrating.wtm` and the transcripts markers together — to a 3.7
snapshot gets a genuine 3.7 volume, which boots as legacy (or migrates again). That is the
rollback of §12.8 contract 1 and is only detectable with state kept outside the restorable set.

**In-volume opt-out.** `WEBTERM_KEY_IN_VOLUME=1` keeps the MK in `DATA_DIR/master.key` (0600). The
state is `reduced` ("reduced protection" in System health: the key lives next to the data it
protects); `legacy` means the 3.7 key is still in use; `protected` means an external key.

**MK rotation** (`rotate_master_key`, external sources only; the in-volume mode would need two
files to change together and is refused in 3.8.0). Open the current `keys.wtk` with the old MK;
build epoch + 1 with the same installation id, `mk_id` = id(new MK), retired ids = the old
retired ids ∪ {old MK id} (sorted, the new id removed; more than 64 → refuse), KWK and SNK
re-wrapped under the new `K_mw`, every KWK-wrapped envelope copied byte for byte; publish; re-open
with the new MK. A crash leaves the old file (opens with the old MK only) or the new one (opens with
the new MK only). Boot needs exactly the current MK.

Rotation has two points of administration, the manifest and the external key source, and the
gateway cannot know by itself which one a crash left current. Procedure (offline: gateway
stopped, the rotation command takes the process lock):

1. Generate the new MK and **persist it first** where the gateway will read it (a new file, not
   overwriting the old one). `new_key_file` is a **required** parameter of `rotate_master_key`
   (no in-memory-only rotation). After the old MK has opened the current manifest and before
   anything is published, the file is opened the pinned way (same checks as boot: no symlink in
   the path, owner, mode, encoding, not in the data tree), must equal the new MK
   (`new-key-not-persisted` otherwise), and then **that fd and its directory's fd are fsynced**
   (`new-key-not-durable` on failure; nothing published). A manifest therefore never names a key
   that exists only in the page cache.
2. Keep **both** key files until **a boot with the new key has succeeded**. A crash or a restart
   between the publish and the configuration change leaves either manifest durable; exactly one of
   the two keys opens it.
3. `keys.expected_mk_id(DATA_DIR)` parses `keys.wtk` **without the key** and
   `keys.key_file_mk_id(path)` derives the id of a key file. Both are **unauthenticated
   diagnostics** (no MAC is checked): a CLI must label them so and never use them as an
   authorization, as proof that a key matches, or as proof of durability. Only the authenticated
   open at boot decides. The operator points the configuration at the file whose id matches,
   starts the gateway, and only after that boot succeeds retires the old key file.
4. Retired MK ids: a retired id stays listed while backups made under it may still be restored
   (they carry a manifest that opens only with that MK). Remove an id — and destroy the old key —
   only after every backup made under it has expired; the 64-id bound is a policy limit, not a
   reason to drop ids early.

**Guarantee (wrong or missing key; refusals of kind `invalid-key` or `preflight-io` only).** A boot that refuses
in preflight writes nothing in `DATA_DIR` except creating `.lock` (empty, 0600) and, from the
gateway's boot, `.maint.lock` (empty, 0644; PR4 review M3) if they did not exist. Two refused boots in a row leave, for every
entry under `DATA_DIR` (recursively, symlinks not followed): the same names, types, modes, sizes,
contents and symlink targets — between the state before the first boot and after the second,
`.lock` excepted, and between the first and the second boot with `.lock` included. Timestamps
(`atime`, directory `mtime` after the creation of `.lock`) are not part of the guarantee. This
holds with a staged restore present: staging is never read before the key is verified. Refusals
of kind `operation-incomplete` or `commit-unknown` make no such promise; their recovery is in the
*Outcomes* table above.

**Wiring checklist (must be closed before `keys.boot()` is called by the real boot).** PR2 is
tested in isolation; these are not implemented and each needs its own change and test:

1. **Preflight before every mutation.** `keys.boot()` (lock, inventory, key source, key check)
   runs before `config.ensure_dirs()`'s clean-up and cap trimming, before the staged-restore
   apply and before any other write in `DATA_DIR`; those steps then run under the same lock.
   Directory bootstrap becomes explicit (what may be created before the lock: only `DATA_DIR`
   itself). The lock and directory fds stay open for the lifespan, also on error paths.
2. **3.7 staged restore.** Define what happens to a 3.7 `restore-pending/` + `.restore-flag`
   found on a `legacy-3.7` volume before migration (apply first under the 3.7 key, then migrate;
   or refuse and ask), and never publish the final migrated state before the restore set is
   reconciled.
3. **Prove FK_legacy before publishing.** Migration currently accepts any 32-byte `secret`.
   Before step 4, decrypt representative legacy data with it (a vault entry, the forward HMAC
   check, an encrypted setting) and refuse if nothing verifies; a foreign 32-byte file must not
   become `FK_legacy`.
4. **Key selection by migration state.** The vault and the forward-token HMAC use `FK_legacy`
   for data written before the migration and `FK` for new data; the choice follows the
   migration state recorded in the keyring/DB, never a guess on decryption failure.
5. **Legacy copies of the raw key.** 3.7 snapshots (`backups/*.wtsnap`) and `pre-restore-*.keep`
   files contain the raw `secret`. They are a separate protection and retention item: list them
   in System health, and define when they are re-encrypted or expired after the migration.
6. **Backup and restore move to `keys.wtk` first.** Backup reads `keys.wtk` (never `secret` or
   the MK); restore validates the restored `keys.wtk` with the configured MK before anything is
   replaced, and never deletes `.lock`. *Implemented in §12.10 (PR3), active once a `keys.wtk`
   exists; it still needs the boot to register the keyring provider, call
   `backup.set_boot_protected(True)` from the inventory taken under the process lock (so a
   missing `keys.wtk` is never read as legacy), run `apply_pending_restore` under that lock
   (it may replace `backups/.restore.lock` with it) and re-open `keys.wtk` after an apply.
   `backup.volume_kind()` is the lock-free routing PR3 uses until then.*
7. **Resume and mixed-artefact gate.** Keep the authenticated pre-commit resume tests (edited
   marker MK id + another MK, FK_legacy ≠ `secret`, broken MAC → `migration-proof-invalid`;
   crash at every resume step → same installation) and the mixed-artefact tests (pre-commit +
   a reserved name → refused) green, and add the equivalent for every new bootstrap/migration
   branch: no branch may publish a new keyring over data already protected. Restore and the
   writers import the reserved namespace from `keys.py`.
8. **Location, rotation, process exclusion.** Keep the pinned-fd location check, the rotation
   contract (required `new_key_file`, fsync of the file and its directory, both keys kept until a
   boot with the new one succeeds) and the concurrent path-mutation tests green. The lock and the
   `DATA_DIR` fd stay held through boot **and** restore, and every CLI that writes the same data
   (rotation, restore, maintenance) takes the same lock. No 3.7 process may run against the
   volume concurrently (deploy procedure: stop it before the 3.8 boot).
9. **End-to-end preflight.** One test of the real boot order: staging present, lock taken, a
   wrong key → refused before any clean-up or swap, byte-identical. Distinguish legacy volumes
   **without** any verifiable ciphertext (fresh 3.7 install: an explicit eligibility criterion
   decides whether `secret` may become `FK_legacy`) from volumes **with** encrypted data (prove
   `FK_legacy` by decrypting it, item 3, before publishing). The forward-token HMAC is handled per
   its meaning in the code; if a rotation or the migration changes the key it uses, existing
   forward tokens are invalidated explicitly (and the UI says so), never silently.

**Status (PR4, wiring).** Each item, where it is closed:

1. *Preflight before every mutation:* `bootkeys.prepare()` creates only `DATA_DIR` itself, then
   `keys.boot()` (lock, inventory, key source, key check) runs before `config.ensure_dirs()`,
   `core.cleanup_cap_temps()`, the staged-restore apply, the vault and `db.connect`. The
   `BootResult` (lock + `DATA_DIR` fd) is kept in `bootkeys._boot` for the life of the process,
   also when a later boot step fails; only process exit releases it. Before `boot()` returns, the
   same holds once anything was written (review M2): `ProcessLock.mutated` is set by the first
   publication or removal and by the hook before it applies a 3.7 restore, and from then on
   every error path keeps the lock (and `.maint.lock`) in `keys._RETAINED` until exit, a raw
   `OSError` is reported as `io-error` of kind `operation-incomplete` (never `preflight-io`), and
   an `invalid-key` refusal is re-labelled `operation-incomplete`. A refusal logs one line
   (`boot refused: <reason> (<name>) [kind=…] — <hint>`, never key material) and the lifespan
   raises, so uvicorn exits non-zero. Test: `boot_keys` "main.lifespan" (wrong key + staging +
   cap temporaries → refused, nothing cleaned up, tree unchanged).
2. *3.7 staged restore:* on a `legacy-3.7` volume with a valid source, the `before_migrate` hook
   of `keys.boot()` applies the 3.7 staging first (the 3.7 code, under the process lock, with the
   3.7 key it carries), then proves FK_legacy on the **restored** database, then migrates in the
   same boot. A staging next to `migrating.wtm` is refused (`staged-restore-during-migration`; the
   protocol never produces it). Without a source: exactly 3.7 (apply, then `data/secret`).
   Review M2: with a source, the staging is checked **before** any live mutation
   (`bootkeys.check_legacy_staging`): `.restore-flag` and `restore-pending/` with `webterm.db`
   and a 32-byte `secret`, all plain, else `staged-restore-incomplete` (3.7 would silently skip
   it; a migration does not); and the staged `secret` must prove the staged database by the
   item-3 rule, else `staged-restore-invalid`. Both are `invalid-key` (nothing written). An apply
   that then reports nothing applied is `staged-restore-not-applied` (`operation-incomplete`).
3. *FK_legacy proven:* `bootkeys.prove_legacy_key` first refuses a non-empty `webterm.db-wal`
   or `webterm.db-journal` (`legacy-db-wal-pending`, before any read: an immutable open cannot
   see the WAL, so a checkpointed valid token next to newer or mixed values in the WAL would
   prove nothing; **stop the 3.7 gateway cleanly first**, a clean stop checkpoints the WAL). It
   then opens `webterm.db` read-only and immutable (through the pinned `DATA_DIR` fd; no
   `-wal`/`-shm` is created) and takes a **complete inventory** (review H4,
   `bootkeys.legacy_inventory`): every non-empty row of every `*_encrypted` column of every
   table and every `app_settings` value (a token, or JSON holding one at any depth), streamed,
   with no row limit before classification. Each value is classified: a Fernet token (optionally
   `FKL:`) is a candidate; a placeholder or plain text is not a vault value; `FK:` anywhere →
   `legacy-db-has-protected-values`; a BLOB / number in an `*_encrypted` column, a broken `FKL:`
   value, a damaged token (`gA…` that is not a whole token) or unparseable JSON holding `gA` /
   `FK:` → `legacy-db-unclassifiable` (subject: `table.column` or `app_settings[key]`); more
   than 500 000 vault values → `legacy-db-inventory-too-large`. None of these is ever
   `no-ciphertext`. Only **decryption** has a budget (256 values: the first 4 of each source
   first, then the rest in order), and at least one of them must decrypt with `secret`.
   **Proof rule (owner decision, 2026-11-24): at least one value decrypts.** One decrypting value
   proves the key; the remaining values are not checked one by one, and a value that does not
   decrypt does not refuse the migration when another one does.
   **Eligibility rule:** a database with no encrypted value at all in the complete inventory (or
   no database and no WAL) is eligible, because nothing exists that a wrong key could make
   unreadable. A value already carrying the `FK:` prefix next to a 3.7 `secret` is refused (mixed
   set). Refusals are `invalid-key` (nothing written) unless a 3.7 restore was applied first
   (`operation-incomplete`).
4. *Key selection:* `security.encrypt_secret` writes `FK:` + Fernet(FK) on a protected / reduced
   volume and the unprefixed 3.7 form in the legacy state (so a 3.7 image still reads what a 3.8
   legacy boot wrote); `decrypt_secret` routes by prefix only (`FK:` → FK, `FKL:` or none →
   FK_legacy) and raises `InvalidToken` for a key the process does not hold. The forward-token
   HMAC keeps its derivation from FK_legacy while it exists (no invalidation at migration); a
   fresh protected install derives it from FK. **Later (not in PR4):** a verified, resumable
   re-encryption job moving every FK_legacy value to FK, after which FK_legacy is retired and the
   forward-token key moves to FK with an explicit invalidation of live forward tokens.
5. *Legacy raw-key copies:* System health `crypto.legacy_copies` counts `backups/*.wtsnap` and
   `*.wtsnap.keep` (by name, never opened; `backup.raw_key_copies`) on a protected or reduced
   volume, and the off-host `webterm-*.wtbk` archives named before the volume was first seen
   protected (listed by name at the configured destination, never downloaded; §12.11.13).
   Retention: unchanged (`.wtsnap` expire after 7 days, `.keep` never automatically, off-host
   archives by the destination's own retention).
6. *Backup/restore:* after the key check, `bootkeys.prepare()` registers the keyring provider and
   `backup.set_boot_protected(True)` (the inventory was taken under the lock), runs
   `apply_pending_restore(keys=…)` under the process lock (the `backups/.restore.lock` flock stays
   as the in-process guard for verify/stage), and after an apply re-opens `keys.wtk`
   (`keys.open_protected`) before the vault and `db.connect`.
7. *Resume and mixed-artefact gate:* unchanged and green (`keys` 229/229); the new branches
   (`before_migrate`, the re-open after apply) never publish a keyring: the first reads only, the
   second opens.
8. *Process exclusion:* the gateway holds the lock for its life; `admin.py` takes the same lock
   only for `vacuum` (`NEEDS_LOCK`: it rewrites the whole database file) and refuses with the
   stop / run / start commands while the gateway runs. Owner decision (2026-11-24): the
   break-glass commands that change only database rows (`DB_ONLY`: passwd, disable-2fa,
   logout-all, promote, sso-only, enable) run while the gateway is up, as in 3.7, without the
   lock: none of them encrypts, decrypts, opens `keys.wtk` or publishes anything (argon2 hashes,
   deleted rows, `totp_secret_encrypted` set to NULL). A future command that writes an encrypted
   value must open the keyring read-only through `keys` or join `NEEDS_LOCK`. The read-only
   commands (list, roles, health) do not take `.lock`.
   Review M3: every admin command but `health` opens the database through
   `db.connect_maintenance()`: `mode=rw` (a missing database is refused, never created), no
   SCHEMA / migrations / role seeding / clean-up, no `journal_mode` or other persistent pragma;
   the live schema fingerprint must equal the code's (`db.expected_schema()`, built in memory
   from SCHEMA + MIGRATIONS + `POST_MIGRATION_DDL`), otherwise it refuses ("start the gateway of
   this version once") and closes every connection it opened. Recheck R-M3: the fingerprint
   (`db._schema_of`) holds, per table, the columns with declared type, NOT NULL and primary-key
   position (order-free), every index (explicit: name, uniqueness, partial flag, columns,
   normalized DDL; implicit UNIQUE / PK: origin, uniqueness, columns) and every foreign key, plus
   all triggers and views with their normalized DDL. Second recheck RC-M2: also each column's
   DEFAULT (as written), COLLATE and CHECK clauses and the table-level CHECKs and options (WITHOUT
   ROWID, STRICT), read from the CREATE TABLE text (ALTER TABLE ADD COLUMN appends there), and
   every index through `index_xinfo` (key and auxiliary columns, sort order, collation — two
   implicit UNIQUEs that differ only in collation now differ); DDL is compared by tokens: string
   literals and quoted names exactly, only spacing, comments and keyword case normalised. The
   fingerprint is taken on the connection the command then uses, inside one read transaction
   (BEGIN … COMMIT), so no other file can be swapped in between two opens; the transaction ends
   before the command runs (`passwd` prompts with the connection open; a held lock or snapshot
   would block or fail the gateway's writes), and the schema stays put for the rest of the command
   because of `.maint.lock` (shared; the boot's schema step takes it exclusively). It proves the
   constraints the admin statements rely on (a UNIQUE, a cascade) are there and that nothing extra
   reacts to writes. Limits: it does not validate the rows, does not compare what a collation
   sequence or a CHECK expression means beyond its text, ignores generated / hidden columns, and a
   process that ignores `.maint.lock` is not excluded. Checked once against every historical
   `db.py` in git (48 versions); `tests/schema_history_test.py` keeps three of them (v2.0.0,
   v3.4.0, v3.7.1, from `tests/fixtures/db-schema/`, one with a different column order) as an
   automated regression: each, upgraded through the current `db.connect()`, yields the fresh
   fingerprint. Coordination uses a
   second lock file, `DATA_DIR/.maint.lock` (opened read-only, never written, never removed;
   recheck R-M2: `0600`, owned by the service user — a root `docker exec` that creates it chowns it
   to DATA_DIR's owner before using it and refuses if that fails; a file we own with any group /
   other bit, or without the owner's read bit, is reset to `0600`; group/other access we cannot
   fix, or another non-root owner, is refused; DATA_DIR should be `0750` or stricter): the boot holds it
   **exclusively** from right after `.lock` through the preflight, a 3.7 or 3.8 restore apply,
   a migration and (from `main.lifespan`) `db.connect()`'s schema step, waiting up to 30 s for
   running admin commands (`maintenance-busy` after that); the admin commands take it
   **shared and non-blocking** and refuse (exit 3, "wait until it is up") during those phases.
   With the gateway up the lock is free, so break-glass stays online; `.lock` is never taken by
   them. There is no rotation or restore CLI yet; the host
   `scripts/restore.sh` stops the app and refuses while any container uses the volume, and never
   removes `.lock`. Recheck R-H1: `deploy.sh`, `rollback.sh`, `upgrade.sh`, `backup.sh` and
   `restore.sh` hold one host lock for their whole run (`flock` on `.deploy.lock` in the install
   directory; a child run inherits it, a concurrent one is refused). The pre-3.8 start guard checks
   the `/data` mount of the `app` service in `docker compose config --format json` (a named volume
   with its effective name; a bind directory was read on the host until RC3-M1, below): a divergent `WEBTERM_VOLUME`, an
   existing app container with another `/data` mount, any other mount kind, a second mount under
   `/data`, or an unreadable config are refused; the same plan is re-checked right before `up`
   (rollback.sh restores `.env` / `.prev-image` on a mismatch; upgrade.sh re-checks after syncing
   the host kit). Second recheck RC-H1: only a whole named volume or a plain bind is modelled, so
   `volume.subpath`, a volume definition whose `driver_opts` set `device` or `o=bind`/`rbind` (if
   the volume does not exist yet, compose would create it over a directory nobody listed), bind
   propagation other than `rprivate`, an SELinux relabel option, `consistency`, a read-only
   `/data` and any other unknown key of the mount or of the volume definition are refused (a 3.8
   image is not affected); a bind plan is refused unless the current Docker context (DOCKER_HOST
   included) is a local `unix://` socket, since the directory is listed on this host. The label,
   the plan reader and the volume listing run on the image's ID (`docker image inspect
   {{.Id}}`); the re-check right before `up` requires the same ID and that `services.app.image`
   from the same JSON plan resolves to it (upgrade.sh reads the plan with `WEBTERM_IMAGE` set to
   the target, as deploy.sh will); deploy.sh runs the re-check too. An image missing locally is
   refused, not pulled by the check. Third recheck RC2-H1: the start uses exactly the checked ID
   (`up_checked`: `WEBTERM_IMAGE=<sha256 ID>` for that call only, `up -d --pull never --no-build`;
   `.env` and `.prev-image` keep the human reference, the container's `WEBTERM_IMAGE_REF` the
   label); an `app` service with `build:` or `pull_policy` other than `missing`/`never` is refused
   for every image; rollback.sh confirms the container's image ID; upgrade.sh refuses an unpinned
   (tag) pre-3.8 target, since that target's own deploy.sh starts the reference as given. RC2-H2:
   for a pre-3.8 target the effective `WEBTERM_DATA_DIR` must be `/data` — the service
   `environment` from the JSON plan (`.env` and `env_file` already resolved by compose; an
   unresolved `env_file` or an unreadable environment is refused) and the checked image's
   `Config.Env` (missing, empty or another path = refused). Third recheck RC2-M1: the fingerprint
   also records the `ON CONFLICT` resolution of every NOT NULL / UNIQUE / PRIMARY KEY (column and
   table constraints; an absent clause counts as ABORT, the SQLite default), and table-level
   PRIMARY KEY / UNIQUE constraints with their columns. Fourth recheck RC3-H1: the plan that
   starts is rendered once (`render_checked`: `docker compose --profile '*' config --format json`
   with `WEBTERM_IMAGE=<checked ID>`, all profiles so `--remove-orphans` still knows inactive
   services) into a private `.wt-plan.*` file (0600, install directory, deleted at exit) with
   `services.app.image` set to the ID; `guard_recheck` checks that file and `up_checked` runs
   `docker compose -p <project> -f <that file> up -d --pull never --no-build`. The config is
   rendered twice, with the human reference and with the ID: any difference other than
   `services.app.image` and the `WEBTERM_IMAGE_REF`/`WEBTERM_IMAGE_TAG` environment (e.g. a bind
   source or volume name interpolated from `WEBTERM_IMAGE`), or an `app.image` that does not follow
   `WEBTERM_IMAGE`, is refused for every image. The SSO re-up in deploy.sh re-renders (the OIDC
   settings are new) and accepts only `WEBTERM_OIDC_ISSUER`, `_CLIENT_ID`, `_PROVIDER_NAME` as
   differences from the started plan, then re-checks it. deploy.sh compares the started container's
   image ID with the checked one (no automatic rollback on a mismatch). RC3-M1: for a pre-3.8 or
   unknown target only a whole named volume at `/data` is accepted (listed through the daemon); a
   bind mount is refused, so a bind-mount installation goes back to 3.7 only by restoring the
   pre-migration backup. The lock is per install directory: one kit per volume. An image without a version label is `unknown` (refused on a migrated volume)
   unless the operator sets `WEBTERM_IMAGE_ERA=3.8` for that run; no file-existence heuristic.
   Recheck R-M1: `python3 -m app.hostops stage-restore` exits 0 only when the flag is published and
   its directory fsynced (`backup.StageProgress.committed`), 3 when it refused before the first
   rename into DATA_DIR, 4 when anything failed after that; `restore.sh` restarts the app on 0 and
   3 only and prints recovery steps otherwise. The 3.7 staging path on a pre-3.8 volume uses the same
   discipline: the set extracted and fsynced in a private directory, the old flag removed durably,
   the set renamed into place, the flag written tmp → fsync → rename → directory fsync. Recheck
   R-H2: a pre-3.8 archive's `secret` must decrypt at least one value of the archive's own database
   (`legacyvault.prove_legacy_key` through `backup.prove_legacy_secret`, the same inventory and
   budget as the migration) before anything is published, in `backup.stage_restore` itself and in
   `hostops verify`: the legacy import onto a protected volume through the strict extractor
   (`backup.verify_legacy_import` = the staging's own checks, in a private directory), a 3.7
   restore onto a pre-3.8 volume after the 3.7 checks. `restore.sh` has no separate scanner any
   more. Second recheck RC-M1: one legacy pipeline. `backup.restore_route` decides by the INNER
   format (after the WTBK1 layer) and the target's policy — `wts` (protected only, never with
   `--legacy-import`), `legacy-import` (protected + the flag), `legacy-volume` (pre-3.8 volume,
   without the flag) — and is called by `hostops verify`, `hostops stage-restore` and
   `stage_restore` alike, so a WTBK1 holding a 3.7 tar gets the same verdict in verify (before the
   app is stopped) as in staging. Every 3.7 archive, on either target and in verify, the API
   verify and `_inspect` alike, goes through `_extract_legacy_strict` (verify writes only the
   database; the other members are read and hashed the same way); the strict reader refuses
   non-canonical names (`./x`, `a//b`, `..`, a leading `/`), duplicates and names that differ
   only in case. The staging proves the exact published pair again right before the first change:
   on a legacy volume the staged `webterm.db` with the `secret` read back from the set, for the
   import the staged `webterm.db` with `FK_legacy` read back from the staged keys.wtk. Recheck
   R-L1: `backup.sh` publishes a protected archive from a unique `mktemp` file, `sync`ed, `ln -T`ed
   to its exact final name (RC-L1: a directory that appeared there is refused, nothing is linked
   inside it), then the directory `sync`ed.
9. *End-to-end:* `tests/boot_keys_test.py`: legacy + no key (tree byte-identical but the two lock files, twice);
   legacy + key (migrated, proven, old values decrypt, new values `FK:`, forward tokens still
   valid); foreign `secret` refused unchanged; no ciphertext eligible; WAL pending refused; mixed
   `FK:` refused; protected + wrong / missing key refused unchanged across two boots; 3.8 staging +
   wrong key refused before any swap, right key applies and re-opens; 3.7 staging + key → restore
   then migrate; second process and admin writers refused; empty volume refused without a key,
   `reduced` with `WEBTERM_KEY_IN_VOLUME=1`. Review fixes: placeholders before a ciphertext past
   the old per-column cap, `FK:` past the old 256 cap and in nested settings JSON, a WAL with
   mixed values next to a valid checkpointed token, unclassifiable values and the inventory cap
   (H4); the supported and refused 3.7 layouts (M1, below); an incomplete or self-inconsistent
   3.7 staging refused before any mutation, the lock kept after a failed mutation (M2); admin
   DB-only refused during the exclusive phase, working after it, no schema change, a missing or
   different schema refused, the boot refusing while an admin command holds `.maint.lock` (M3).

**3.7 compatibility, precisely (review M1).** "Nothing written but `.lock`" describes the
**preflight** only: a 3.7 volume without a key source differs from a 3.7 boot by the two empty
lock files `.lock` and `.maint.lock`; after the preflight the boot makes 3.7's own writes (staged
restore apply, `ensure_dirs`, schema, clean-up). Supported 3.7 layouts (legacy without a key,
migrated with one): `secret` (32 bytes) + `webterm.db` with `transcripts/` and `backups/` as plain
directories; `backups/` as a symlink to another disk (checked through the link by
`backup.volume_kind`). `transcripts/` as a symlink to another disk is classified `legacy` by
`keys.classify` **only** on a clean 3.7 set (`secret`, no `keys.wtk`, no `migrating.wtm`, no
`master.key` or temporaries): the target is scanned through the root link with the same reserved
-name rules (`keys.find_reserved_through_link`, shared with `backup.volume_kind`) and the boot logs
a `transcripts-symlink` warning. It boots legacy, but a migration is refused
(`transcripts-symlink`): a protected volume's backup refuses a symlinked transcripts root (§12.10),
so the migrated volume could not be backed up; make it a plain directory first. Refused even
without a key (all `ambiguous`, nothing written but the lock files): a database or other data
without `secret`; `secret` not exactly 32 bytes or not a regular file; any reserved name at the
top level (`erasures.wtj`, `.restore`, the `.wt*` family other than the pre-commit marker) or under
`transcripts/` (also through a symlinked root); a symlink target that cannot be opened or listed;
a symlinked `transcripts/` next to any new-format artefact. A resolved key source (a non-empty
`WEBTERM_MASTER_KEY_FILE` / `WEBTERM_MASTER_KEY`, `WEBTERM_KEY_IN_VOLUME=1`, or a key file present
at the default mount path) means migration, whether or not `.env` was edited recently.

Deployment: `install.sh` / `setup.sh` create `secrets/master-key/master.key` (0400, uid 10001, in a
0700 directory of the same owner) only on a new install with no existing data volume; compose
mounts the directory read-only at `/run/webterm-key` and `WEBTERM_MASTER_KEY_FILE` points at the
file. A directory mount, not a `secrets:` entry, because compose refuses a missing secret file and
an upgraded install has none. `upgrade.sh` never creates a key; the opt-in is in
`docs/INSTALL.md` → *Encryption at rest*. The CI and local gate containers set
`WEBTERM_KEY_IN_VOLUME=1` explicitly (ephemeral volumes).

Verified on a real upgrade (3.7.1 image → 3.8 image, scratch volume, read-only rootfs, dropped
capabilities as in compose): no key → legacy, only `.lock` added by the key code; key file 0400 uid
10001 in a 0700 directory bind-mounted at `/run/webterm-key` → migrated; mode 0444, wrong key, no
key on the migrated volume → refused. **Image rollback residual:** a 3.7 image started on a migrated
volume with no stored host credentials does not refuse (its guard only looks at `hosts`): it creates
a new `data/secret`. 3.8 then refuses the volume as `ambiguous` (`secret` + `keys.wtk` without
`migrating.wtm`) until the operator removes that file; documented in INSTALL.md. 3.7 code cannot be
changed, so this stays an operator rule ("never start 3.7 on a migrated volume").

### 12.10 Snapshot container `WTS1` (PR3)

Normative. Closes §12.8 contract 4 and replaces the sketch of §12.6 where they differ.
Implemented in `gateway/app/snapshot.py` (pure codec: file objects in, file objects out, one
chunk in memory) and `gateway/app/backup.py` (what goes inside, where it is stored, restore);
tested in `tests/snapshot_test.py` and `tests/backup_protected_test.py`. Reachable from
production since PR4 (the boot is wired): a volume becomes *protected* only when `keys.wtk`
exists, and until then every backup path runs the 3.7 code unchanged.

**Which path.** `backup.volume_kind()` (and `is_protected()` on top of it), read without the
process lock: *protected* = `DATA_DIR/keys.wtk` is a regular file **and** `keys.classify` says
`protected` (anything else at that name, or a protected volume `classify` calls ambiguous →
refuse). *Legacy* only when `keys.wtk` is absent **and nothing says the volume was protected**:
no host-keys provider registered and no `set_boot_protected(True)`, no key artefact of the new
format (`migrating.wtm[.tmp]`, `keys.wtk.tmp`, `master.key[.tmp]`), no reserved name
(`keys.find_reserved`), no 3.8 staging (a `restore-pending.<generation>` directory,
`restore-pending/keys.wtk`, `restore-pending/restore.json`, a JSON `.restore-flag`) and no WTS1
file in `backups/` (`*.wts`, `*.wts.keep`, `*.wts.tmp`). Any such trace with `keys.wtk` missing
refuses **every** backup, verify and restore operation (a lost manifest never reopens the tar
with `secret`). The supported 3.7 layouts stay legacy (R-M3): a `backups/` or `transcripts/`
that is a symlink to another disk is checked **through the link** (names only: `*.wts*` in
`backups/`, reserved names in `transcripts/` and one level of real subdirectories below it) and,
when clean, classified legacy with a logged warning; a link whose target cannot be listed is still
a trace (refused). On a protected volume nothing changes: `transcripts/` as a symlink refuses a
backup with transcripts. A clean result is cached per process, keyed by the `stat` of `DATA_DIR`,
`keys.wtk`, the key artefacts, the flag, `restore-pending`, `backups/` and `transcripts[/arhiva]`
(with and without following links) and the boot state, and dropped by every stage and apply; a
refusal is never cached. `keys.classify` (the boot inventory) still reports a symlinked
`transcripts/` as ambiguous; the wiring PR must make the authenticated boot state the authority. `make_snapshot` (the 3.7 tar) runs only on a
volume classified legacy. *Legacy*: exactly the 3.7 code (`make_snapshot`, `.wtsnap`, WTBK1
downloads, `restore-pending/` with `secret`). *Protected*: WTS1 everywhere below. The
keyring comes from the caller (`keys=HostKeys(ring, mk)`) or from a provider the boot registers
(`backup.set_host_keys_provider`); with neither, every protected operation is refused — never
treated as legacy. On each use `keys.wtk` is re-read and must open with that MK and show the same
installation id and epoch as the keyring the process holds.

**Bytes** (little-endian unless marked BE):

| Part | Bytes |
|---|---|
| header (60 B) | `"WTS1"` · ver u8 = 1 · flags u8 (bit 0 local envelope, bit 1 portable envelope, others 0, at least one set) · reserved u16 = 0 · installation id 16 B · created u64 (ms) · keyring epoch u64 · MK id 16 B (the host's current MK when written; the portable envelope is under it) · content u8 = 1 (`tar.gz`) · reserved 3 B = 0 |
| envelopes | local first (if flagged), then portable; each 83 B: kind u8 (1 local, 2 portable) · kek_id 16 B · wlen u16 = 64 · AES-KWP(KEK, `"WTS1"` ‖ kind ‖ kek_id ‖ CK 32 B) |
| header MAC | HMAC-SHA-256(HKDF(CK, `"wt/v1/snap-hdr"`), header ‖ envelopes), 32 B |
| frames | flag u8 (0 data, 1 final) · ct_len u32 · AES-256-GCM(HKDF(CK, `"wt/v1/snap-body"`)) ciphertext ‖ 16 B tag |
| end | nothing after the final frame |

- **Keys.** CK, the content key, is 32 random bytes, new for every `Writer` (one per snapshot).
  Local KEK = `SNK` (it wraps nothing else); kek_id = key id of SNK. Portable KEK =
  `HKDF(MK, "wt/v1/portable")` (info = label ‖ 0x00, the §12.2 derivation); kek_id = its key id,
  and the header's MK id must be `key_id(MK)`. Like the keyring envelopes, the outer kind and
  kek_id are repeated inside the KWP plaintext, so a relabelled envelope fails to unwrap.
- **Frames.** nonce = 8 zero bytes ‖ counter u32 BE; AAD = header MAC ‖ counter u32 BE ‖ flag u8.
  Data frames carry exactly 1 MiB of plaintext, except the last data frame (1 B…1 MiB; never
  empty); the counter starts at 0 and increases by one per frame, the final frame included.
  The final frame is exactly one, with plaintext = data-frame count u64 ‖ total plaintext length
  u64 (ct_len = 32).
- **Reader rules.** Header fields strict (magic, version, flags, reserved, content type) → the
  envelope the caller can use (local only with SNK *and* the same installation id; portable only
  with an MK whose id is the header's) → KWP unwrap → header MAC → frames. Before a frame's body
  is read: flag ∈ {0, 1}; a data ct_len in (16, 1 MiB + 16]; a final ct_len of exactly 32; the
  counter below 2³²−1; the running plaintext within the caller's budget (default 4 GiB); a data
  frame after a short one → refused (non-canonical). A tag failure, a final with the wrong count
  or length, a missing or duplicated final, any byte after the final, truncation anywhere,
  reordered, dropped or foreign frames → refused. `read()` without a size is refused (bounded
  memory: at most one frame is buffered).
- **Writer discipline** (like `txformat.Writer`). One caller at a time: a non-blocking lock, and
  a concurrent call (another thread, or the sink re-entering the writer) **breaks** the writer
  instead of waiting. The frame counter is reserved before encryption. Every sink `write` must
  return the full length: `None`, a short count or an exception breaks the writer and the
  container is abandoned. The writer enforces the reader's plaintext budget. CK comes only from
  `secrets`; the test vector fixes it through a private module hook (`_fresh_ck`), never a
  parameter.
- **Retry after an ambiguous write.** A snapshot file is written as `<name>.tmp` (`O_EXCL`,
  `O_NOFOLLOW`, 0600) → fsync → **read back and verified** (the full restore reader, hash-only)
  → rename → fsync of the directory; any failure removes the tmp and the next attempt is a new
  `Writer`, i.e. a new CK: the counter nonces never repeat under one key. A transcoding (stored
  local snapshot → portable download) also uses a new CK.

**Content** (the `tar.gz`, streamed through the Writer; `w|gz`, so the archive is never held in
memory): `webterm.db` (`VACUUM INTO`), `keys.wtk` (the manifest bytes only — useless without the
MK), `agent-signing.key/.pub` when present, `transcripts/…` when asked, and **last**
`wts-manifest.json` = `{"format": "wts-content-1", "files": [{name, size, sha256}, …]}` for every
regular file before it (canonical JSON: sorted keys, no spaces). The tar is plain **USTAR**
(no PAX/GNU extensions). Never `secret`, `master.key` or the MK, even when a `secret` is still on
the volume (the migration's `secret_leftover` sub-state). Each file is hashed on exactly the bytes
archived (a transcript that shrinks while read is first copied, up to its stat size, into a
private temp file). Phase 1: the DB is plaintext *inside* the encrypted container (it holds the
Fernet ciphertexts as today).

- **Transcript inventory (allowlist, not exclusions).** `transcripts/` is opened with
  `O_DIRECTORY|O_NOFOLLOW` (a symlinked root, or a root that *is* `DATA_DIR` → the whole backup is
  refused) and walked through directory fds: only `transcripts/<name>.out|.cast` and
  `transcripts/arhiva/<name>.out|.cast` (`[A-Za-z0-9_-]{1,128}`, no reserved name), only regular
  files with `st_nlink == 1`, re-checked on the opened fd; never a file whose `(st_dev, st_ino)`
  is `secret`, `master.key[.tmp]`, `keys.wtk[.tmp]`, `migrating.wtm`, the signing key, the DB,
  `.lock`, `DATA_DIR` or the external key file. Symlinks, hardlinks, other names and other
  directories are skipped and logged. **Limit:** a *copy* of key bytes written into an allowed
  recording name is archived (inside the encrypted container); the inventory can stop aliases,
  not arbitrary content.
- **Fleet signing key (R-H2).** `agent-signing.key` and `.pub` are read through one
  `O_NOFOLLOW` fd each and checked on that fd: regular, ≤ 64 KiB, `st_nlink == 1`, and an inode
  that is none of `secret`, `master.key[.tmp]`, `keys.wtk[.tmp]`, `migrating.wtm`, the DB (and its
  `-wal`/`-shm`), `.lock`, `DATA_DIR` or the external key file; any of these → the whole backup is
  refused (never archived, never skipped silently). The files are a **pair**: both or neither
  (one alone → refused); `.pub` is 64 lowercase hex (+ optional newline); an unencrypted PKCS8 PEM
  must be Ed25519 and derive exactly that public key. A passphrase-encrypted PEM can only be
  checked for form (no passphrase at backup time): accepted, the pair match unproven. The same
  check runs on import (WTS1 restore, verify, transcoding, the 3.7 import) on the members held in
  memory, before anything is staged.
- **Writer budgets.** The writer enforces the reader's limits while producing (members ≤
  200 000, unpacked tar ≤ 2 GiB, content manifest ≤ 4 MiB, plaintext ≤ 4 GiB) and reports success
  only after the produced container passed the restore reader (files: before the rename; the
  in-memory portable container and a transcoded download: before they are returned).

**Restore reader** (also used by verify, by transcoding, by the post-write check and by the 3.7
import — one strict extractor, `tarfile` is not used to read): names canonical
(`[A-Za-z0-9_@+=-][A-Za-z0-9._@+=-]*` per component, no `.`/`..`/empty/absolute, at most 5
components), only the files above at the top level, under `transcripts/` only the allowlist
above (directories `transcripts` and `transcripts/arhiva`), no duplicates, the manifest last and
nothing after it, at most 200 000 members (counted on every header before it is processed), the
gzip stream with **two decompression budgets** checked after every 64 KiB step — absolute (2 GiB,
the 3.7 cap) and ratio (output ≤ max(64 MiB, 1024 × compressed input so far)) — one gzip member.
Tar profile: POSIX USTAR headers only (checksum, `ustar\0` + `00`, numeric fields octal, no
base-256, empty link name, zero header padding), type regular file or directory only, zero
padding after every member, **both end blocks zero** and nothing but zeros up to the end of the
decompressed stream (the parser reads it itself, so no byte can hide in a read-ahead buffer),
then the WTS1 final frame and EOF. PAX headers are refused in a WTS1; in a 3.7 import only one
header per member, ≤ 8 KiB, keys `path mtime atime ctime uid gid uname gname`. The content
manifest is strict JSON: UTF-8, no duplicate keys, no floats or constants, exact key sets and
types (`size` an int, `sha256` 64 lowercase hex), and byte-equal to its canonical form; every
parse error is a `SnapshotError` (400), never a 500. The extracted set must equal the manifest
(names, sizes, SHA-256); `webterm.db` and `keys.wtk` are required; the signing files are a valid
pair or absent (above); the DB passes `PRAGMA integrity_check` **and** holds the gateway's
minimal schema (`users`, `hosts`, `sessions`, `app_settings`; R-M2); the inner `keys.wtk` must open (`open_keyring_bytes`, profile v1) with the MK
the **header** names — the host's or the operator's — and carry the header's installation id,
epoch and MK id, and an SNK (writers keep outer and inner MK equal, see M4 below). The table
check proves a sound gateway database, not its full schema version nor that `FK_legacy` decrypts
it (§12.9 checklist item 3).

**Structural vs restorable** (R-M2). *Structural* = everything above except the database
(`_verify_wts(…, dest=None, restorable=False)`, hash only, nothing written). *Restorable* =
structural + the database check, on the extracted set (stage, verify) or, for a container being
produced, on `webterm.db` alone extracted into a private temp dir. Every produced container is
checked **restorable** before it is published or returned (scheduled `.wts`, safety copy,
download, re-export of a stored `.wts`); `verify` reports `restorable: true`.

**Export size** (R-M2). A download / remote upload is built in memory under a cap: its WTBK1 must
fit the restore route's upload limit (`backup.UPLOAD_MAX` = 512 MiB, which `backup_api` uses for
the uploads too). A bigger export is refused while it is produced (`SnapshotTooLarge` →
`backup.limitExceeded`), never handed out as a file no route can restore. Scheduled local `.wts`
snapshots are not capped (they are verified and restored by name; an offline import of a larger
file is a follow-up). Legacy volumes keep the 3.7 behaviour.

**Paths:**

| Path | Container | Opens with |
|---|---|---|
| scheduled local snapshot `backups/webterm-…wts` | WTS1, local envelope only | this installation's SNK |
| download (`make_encrypted`), manual and scheduled remote upload | WTBK1 (scrypt passphrase, mandatory) around WTS1 local + portable | passphrase **and** (SNK of the same installation, or the MK) |
| download of a stored `.wts` (`encrypt_stored(name, pass, mk=)`) | transcoded (streamed, no plaintext on disk) to WTS1 local + portable with a new CK; the inner `keys.wtk` is authenticated with the MK its header names and **re-wrapped under the current MK** (same installation and epoch), so one MK opens the result; a snapshot made before a rotation needs the old MK as `mk=` ("needs master key <id>"); then WTBK1 | as above |
| pre-restore safety copy `backups/pre-restore-<ts>-<restore id>-<random>.wts.keep` (R-L1: published with `link(2)`, never replaces an existing copy; with the live transcripts when the apply replaces them, R-M1) | WTS1 local + portable | the host MK (still opens after `keys.wtk` changed) |

The passphrase is mandatory for every archive that leaves the host (downloads, all remote
profiles): the product promises "two secrets" for a stolen remote archive (V3-M1), and the
remote credentials are not counted as one. Neither secret alone opens it (tested).

**Restore** (`stage_restore(blob, passphrase, keys=, mk=, legacy_import=, prefer=)`):

1. The WTBK1 layer → a WTS1 (`"WTS1"` magic) or a 3.7 `tar.gz`.
2. WTS1 on a legacy volume → refused (it can be restored only once `keys.wtk` is set up).
3. WTS1 on a protected volume → unlock: the local envelope when the header names this
   installation, otherwise (or when the local envelope is under another SNK — a recovered
   installation — or with `prefer="portable"`, chosen before any body byte is read) the portable
   one with the operator's `mk` (a snapshot from another installation, or made under a retired
   MK) or the host MK when the header names it. Under the operations lock
   (`backups/.restore.lock`, `flock` non-blocking: a second verify/stage/apply is refused with
   `backup.busy`, and `.restore-verify-*` left by a crash are removed), the whole reader above
   runs into a private 0700 directory under `backups/` (`.restore-verify-*`, same filesystem as
   the staged set). Only after everything passed: the inner keyring is **re-wrapped under the
   host MK** (KWK and SNK under the host `K_mw`, the KWK-wrapped keys unchanged; installation id of
   the snapshot; epoch = max(snapshot, host) + 1; retired ids = the snapshot's ∪ its MK id, plus
   the host's own when it is the same installation, minus the host MK id; > 64 → refused),
   replacing the snapshot's `keys.wtk`; then the set is published (below). A wrong key, a
   tampered container or any content check failing leaves no new staged set (the previous flag and set unchanged), no
   temp directory. The returned info says what the backup does **not** carry
   (`live_transcripts_kept`, `live_transcripts_quarantined`, `live_signing_key_kept`).
4. A 3.7 `tar.gz` on a legacy volume → the 3.7 code, unchanged.
5. A 3.7 `tar.gz` on a protected volume → refused unless `legacy_import=True` (the explicit
   import of §6): the archive goes through the **same strict extractor** (profile "legacy": also
   `secret`, no manifest, small PAX headers; no `tar.extract`, so no links of any kind), its
   `secret` (regular, exactly 32 B) is kept in memory only and becomes `FK_legacy` of a new
   `keys.wtk` (this installation, host MK, the other keys unchanged, epoch + 1); only
   `webterm.db`, `agent-signing.*` and the transcript allowlist are extracted (anything else →
   refused); the DB check runs on exactly the files that are then published (one extraction).
   The raw key is never written to staging.

**Staged set** (H1, R-H1). Publication of a verified directory: every file and directory
fsynced; then `restore.json` = canonical JSON `{format: "wt-restore-1", generation (random
128-bit), created, installation_id, epoch, mk_id (of the staged keyring), files: [{name, size,
sha256}], dirs}`, fsynced with its directory; then **one rename** to its own generation directory
`restore-pending.<generation>` with fsync of both parents; the flag **last**, atomically
(`.restore-flag.tmp`, fsync, rename, directory fsync) = `{format: "wt-restore-flag-1", manifest:
sha256(restore.json), state: "staged", set: <generation>}` — the flag is the pointer that switches
from the previous set to the new one; only after it is durable are the generations it does not
name (the previous set, an interrupted stage, a 3.7-named `restore-pending/`) moved aside and
deleted. A crash or an I/O error at any point leaves the previous flag with its complete set or
the new flag with its complete set, never a flag without its set (fault-injected at every step
and every fsync, including while a staged set is being replaced). **A flag in `applying` or
`committed` is never replaced**: stage (WTS1 or the 3.7 import) is refused with 409
`backup.restoreInProgress` until apply has finished the journal; a malformed flag is refused too.

**Apply** (`apply_pending_restore(keys=, force_without_safety_copy=False)`, at boot before
`db.connect`). No flag and no `restore-pending/` → nothing to do (as in 3.7). Otherwise the volume
is classified first (above): an ambiguous volume → refuse; legacy → the 3.7 code. Protected →
under the operations lock, a **journal kept in the flag**:

- no flag, staging present → an interrupted stage: ignored (logged), replaced by the next stage;
  with a flag, the generations it does not name are removed first;
- a 3.7 flag (a timestamp), a flag without its staging, a staging without `restore.json`, a
  manifest whose digest is not the flag's, a missing / changed / extra file, a non-regular entry,
  a staged `keys.wtk` that does not open with the host MK or does not match the manifest's
  identity, no keyring → **refuse** (boot stops; nothing touched), never "nothing to do";
- `staged`: the set is re-validated against its manifest; **mandatory** safety copy
  (`pre-restore-<ts>.wts.keep`, WTS1 local + portable, verified like every produced container);
  if it cannot be made the apply is refused unless the caller passes
  `force_without_safety_copy=True`; then the flag becomes `applying` (+ the safety copy's name and
  the **dataset decision** `quarantine`, taken once and resumed from the flag: once `keys.wtk` is
  replaced the live identity can no longer be compared);
- `applying`: the set is re-validated; `keys.wtk` replaced atomically if it differs
  (`keys.wtk.tmp`, `O_EXCL|O_NOFOLLOW`, fsync, rename, directory fsync, read-back); the fleet
  signing key **pair** when the backup has it (both files, or neither: the live pair stays; a
  staged half pair is refused); transcripts when the backup has them, as a durable copy
  `transcripts.restoring` then two renames through `transcripts.pre-restore` (the replaced ones
  are in the safety copy); without transcripts in the backup the **dataset rule** (R-M1) applies:
  the same installation id → the live transcripts stay (logged, `live_transcripts_kept`); another
  installation id → the live `transcripts/` is moved whole to `backups/quarantine-<restore id>/`
  (`live_transcripts_quarantined`: its session ids may collide with the restored DB's); the DB
  last (durable copy +
  rename), `-wal`/`-shm` removed, `DATA_DIR` fsynced; then the flag becomes `committed`;
- `committed`: the staging is moved aside and deleted, then the flag is removed.

Each step is idempotent (copies, not moves: the staged set stays intact until the commit), so a
re-run after a crash at any step converges (fault-injected at every step and at fsync points).
The caller must **re-open** `keys.wtk` afterwards: a restore from another installation changes
the installation id, and any restore raises the epoch (the old keyring is then refused by
`backup._host`).

**Legacy copies of the raw key (wiring item 5).** 3.7 snapshots `backups/*.wtsnap` and
`pre-restore-*.wtsnap.keep` contain `secret` in clear. They stay listed, verifiable, downloadable
(WTBK1) and restorable (through the explicit import on a protected volume), and the retention
still deletes `*.wtsnap` after 7 days; `*.keep` files are never deleted automatically. They are
now listed read-only by `backup.list_keep_copies()` (`raw_vault_key` marks the 3.7 ones) and in
`GET /api/backup/status` as `keep_copies`; System health must flag them after the migration (not
in PR3).

**API errors** (L1). `SnapshotWrongKey` with a header MK id → `backup.needsMasterKey` (vars
`{id}`); other key mismatches → `backup.wrongKeys`; any budget (`SnapshotTooLarge`) →
`backup.limitExceeded` (also an export over the upload limit, on the download route); a concurrent
verify/stage → 409 `backup.busy`; a stage while an apply journal is unfinished → 409
`backup.restoreInProgress`; the 3.7 messages keep their
codes. The detail stays the module's short English text (reason codes, no parser dump). Uploads
(`/api/backup/restore`, `/api/backup/verify`) are refused with 413 from `Content-Length` before
the body is read, and cut off at 512 MiB while streaming when the length is absent.

**Known limits (follow-up items).**

- WTBK1 is single-shot AES-GCM: downloads (`make_encrypted`, `encrypt_stored`) and uploads hold
  the whole archive (≤ 512 MiB upload, the WTS1 inside it) in memory, and the in-memory portable
  container is verified before it is wrapped. The host path (`backup.sh` / `restore.sh`) uses the
  streamed layer WTBK2 instead (§12.10.1) and has no fixed size cap; the in-app routes keep WTBK1
  and their limits (they also accept a WTBK2 upload, read in memory under the same limit).
- The 3.7 legacy restore path (legacy volumes) is untouched: `_gunzip_bounded` still inflates up
  to 2 GiB in memory and uses `tarfile`; it disappears with the migration.
- No global concurrency limit for downloads / scheduled backups; verify, stage and apply are
  serialised by the operations lock only.
- Plaintext temp copies remain, private (0700/0600) and removed on every path: the `VACUUM INTO`
  copy and transcript spool files, the restorable check's copy of `webterm.db` and the WTS1 that
  `hostops backup` writes before wrapping it (all in a per-operation work dir `backups/.work/<op>-*` on the
  data volume, never the system temp dir: the production container is read-only with a 64 MiB
  `/tmp` tmpfs; each work dir is held under flock while in use, and a dead one is swept at boot and
  before the next operation), the verify/stage directory and `restore-pending.<generation>/` (DB,
  signing key, transcripts), and `backups/quarantine-*` (moved transcripts, removed by hand). Their remanence on disk is outside the phase-1
  promise (it covers `secret`, `master.key` and unwrapped keyring keys, which never reach them,
  also not through an alias — H3).
- `FK_legacy` of an imported 3.7 backup is not yet proven to decrypt its DB (§12.9 item 3).

**Not in PR3 / decisions to confirm.**

- A protected restore always replaces `keys.wtk` with a re-wrapped one, even for the same
  installation, so a snapshot made before a legacy import (another `FK_legacy`) restores
  consistently. Writers now keep the header MK id equal to the inner `keys.wtk` MK id (a
  re-export re-wraps the inner keyring under the current MK), so a container needs exactly
  **one** MK: the one its header names. A local snapshot or download made before a rotation needs
  that older MK (`mk=`); the error names its id (`backup.needsMasterKey`). A retired MK must
  therefore be kept as long as backups made under it are kept.
- `keys.wtk` replacement in `apply` writes directly (not through `keys.publish_manifest`, which
  requires the same installation id); replacing a foreign installation id is a dataset
  operation and must run under the boot's process lock when wired (the operations lock in
  `backups/` is the PR3 stand-in).
- Routing: PR3 classifies the volume lock-free (`volume_kind`); the wiring PR must route from the
  boot state (`set_boot_protected`, the provider) and keep the lock through apply. There is no
  backup CLI yet; any future one must use the same classification and lock.
- `restore-pending.<generation>/` still holds the fleet signing key and the plaintext DB (as in 3.7); it holds
  no `secret`, no MK and no unwrapped keyring key (now also not through a transcript alias).
- The §12.4 restore layout (`.restore/<epoch>/`, rename journal, descriptors, erasure journal)
  and the §12.8 contract 5 snapshot coherence (barrier, pins) are not implemented: phase 1 has no
  WTX1 recordings to pin. The restore journal above (flag states) is the phase-1 form; it must be
  extended before recordings or erasures are written (the §12.4 recovery and erasure promises).
- The API does not pass `mk`, `prefer` or `legacy_import` yet (no UI to enter an operator MK);
  until then those routes surface `backup.needsMasterKey` and the operator uses a future CLI.

### 12.10.1 Host archives: streamed passphrase layer `WTBK2` (3.8 rc5)

Normative. WTBK1 is one AES-GCM over the whole archive, so a host backup held the archive (and its
encrypted copy) in memory and was capped at 2 GiB unpacked — production volumes with a few GB of
transcripts could not be backed up (`encrypted backup too large (unpacked-budget)`), a regression
from 3.7's streaming `tar`. The host archive (`scripts/backup.sh` → `hostops backup`, read by
`hostops verify` / `stage-restore` from `scripts/restore.sh`) is now `WTBK2(portable WTS1)`, written
and read with a bounded **payload buffer** whatever the volume's size: the codec holds less than two
1 MiB chunks of plaintext (plus one ciphertext chunk), and every caller of the host path reads and
writes fixed-size blocks (`Writer.write` also consumes a larger argument in 1 MiB blocks). This is
not a bound on the process's total RSS, which also includes scrypt's working memory (64 MiB for the
writer's parameters, up to the reader's 256 MiB cap before the header MAC), transient copies of a
chunk in the AEAD and gzip layers, the member inventory and content manifest (≤ 200 000 members,
manifest ≤ 4 MiB) and SQLite's own memory while the database is copied and checked; no total RSS
figure is published until one is measured with those included. Implemented in
`gateway/app/wtbk.py`; tested in `tests/snapshot_test.py` (codec, vector, tamper, memory),
`tests/backup_protected_test.py` (`host_stream_tests`: a 256 MiB volume streamed, lies refused,
memory bounded), `tests/host_backup_script_test.py` and `tests/txbackup_test.py` (the control
socket path).

**Layout** (integers little-endian unless marked BE):

```
header (56 B)  "WTBK2" | ver u8 = 1 | kdf u8 = 1 (scrypt) | log2_n u8 | r u8 | p u8
               | chunk_log2 u8 = 20 | content u8 = 1 (WTS1) | salt 16 B | nonce_prefix 8 B
               | plain_len u64 | unpacked_len u64 | reserved 4 B = 0
header MAC     HMAC-SHA-256(HKDF(K, "wt/v1/wtbk2-hdr"), header)                        32 B
chunks         n = max(1, ceil(plain_len / 2^20)); chunk i = AES-256-GCM(ciphertext ‖ tag) of the
               plaintext bytes [i·2^20, min((i+1)·2^20, plain_len)), no length prefix;
               key = HKDF(K, "wt/v1/wtbk2-body"), nonce = nonce_prefix ‖ i u32 BE,
               AAD = header MAC ‖ i u32 BE ‖ final u8 (1 only for i = n − 1)
EOF            nothing after chunk n − 1
```

- `K = scrypt(passphrase UTF-8, salt, N = 2^log2_n, r, p, 32 B)`; HKDF is the keyring's
  context-free `derive` (info = label ‖ 0x00). The writer uses `log2_n = 16, r = 8, p = 1`
  (64 MiB, stronger than WTBK1's 2^15); a reader accepts `15 ≤ log2_n ≤ 20`, `1 ≤ p ≤ 4`,
  `128·r·N ≤ 256 MiB`, `chunk_log2 = 20`, `content = 1`, reserved zero — checked **before** the
  KDF runs, so a hostile header cannot buy gigabytes or minutes of scrypt. Salt and nonce prefix
  are random per archive. The key is per archive already (a fresh 16-byte salt); the 8-byte random
  prefix only lowers the probability of a nonce reuse if a salt were ever repeated under the same
  passphrase (two such archives would then need the same prefix as well: about 2^-64 per pair). That
  probability is small, not zero; the design relies on the salt for key uniqueness.
- A wrong passphrase or any header byte changed fails the header MAC before any body byte is
  read ("wrong passphrase, or the file is corrupt"). Every chunk's length follows from the
  authenticated `plain_len`, and its index and final flag are in the AAD, so a truncated,
  dropped, duplicated, reordered or appended chunk fails a tag or the length; bytes after the
  last chunk are refused. A reader releases a chunk's plaintext only after its tag verified, and
  returns end-of-stream only after the last chunk **and** the end of its input are proven.
- `plain_len` is the exact length of the inner WTS1; `unpacked_len` is the exact size of the WTS1's
  decompressed tar stream. Both are authenticated by the header MAC and **enforced**: the WTS1
  reader's plaintext budget is `plain_len`, the gunzip's output budget is `unpacked_len` (plus
  its ratio cap, unchanged), and after the archive's end the unpacked size must equal it
  (`declared-size-mismatch`), before anything is published. The writer refuses more or fewer
  bytes than it declared (no last chunk is written: the output never looks complete).

**Writer** (`hostops backup`). Without the control socket: the portable WTS1 (local + portable
envelopes, as before) is written by the gateway's code into a private file in a work dir on the
data volume (`backups/.work/hostbk-*`, never `/tmp`, never memory), checked **restorable** through
the portable route (the route restore.sh uses elsewhere), and only then wrapped, with its exact
sizes, onto stdout. With the socket (§12.11.3): the gateway verified its spool in full and answers
with its size, SHA-256 and unpacked size; hostops wraps the bytes as they arrive and writes the
last chunk only after the SHA-256 of everything read matched (no second copy on the volume).
`backup.sh` then hashes the temp file, runs `hostops verify` on it (the full restore check) and
publishes it with `ln -T` only when both pass; any failure deletes the temp file.

**Format limits of the host path.** No fixed aggregate cap (the in-app 2 GiB unpacked ceiling does
not apply), but two format limits remain. WTBK2 counts chunks with a u32 (`plain_len` ≤ 2^32 MiB,
4 PiB). A USTAR member is below 8 GiB (an 11-digit octal size field): a database (with its WAL) or
a single recording of 8 GiB or more cannot be archived even when the disk has room.
`backup.member_preflight` refuses such a volume before anything is written, naming the file, and
the tar writer refuses an oversize member itself (`member-too-large`).

**Size budget of the host path** (Codex M2, rc6). Space is counted per filesystem and per phase, and
every host operation keeps a **reserve** free for the gateway on the filesystem it writes:
`backup.headroom` = max(1 GiB, 5 % of that filesystem). The checks before an operation are
estimates; the writes themselves are metered as well (`backup.write_budget`: statvfs every 8 MiB,
and a reservation before sqlite's `VACUUM INTO`), so a writer that would cross the reserve stops
with `NoSpace` and removes what it wrote (the work dir, the spool, the staging dir).

- *Backup without the socket* (`hostops backup`): the work copy (`hostops estimate`: the DB, its WAL
  and every regular file under `transcripts/`, uncompressed, plus tar headers and 1 %) and the DB
  copy taken for the snapshot, then extracted to verify it (one at a time, each ≤ DB + WAL) — plus
  the reserve, on the data volume.
- *Backup through the socket*: the gateway admits a spool only when the volume has the estimate
  + 10 %, the DB copy and the reserve free (and ready spools + the new estimate ≤ half the
  filesystem); its worker writes under the same budget (§12.11.3).
- *Destination*: `backup.sh` needs the archive's estimate free in `WEBTERM_BACKUP_DIR`; when that
  directory is on the **same filesystem** as the data volume (`hostops estimate` reports the
  volume's device; an unknown device counts as the same), it also needs the work copy and the
  reserve, because the archive grows while the work copy (or spool) still exists.
- *Verify* (`hostops verify`, the staging's acceptance, §12.10.1 "Pinned digest" below): its scratch
  holds only what the checks read — the DB, the keys, the signing pair, the erasure journal and the
  WTX generations; 3.7 plaintext recordings are hashed and checked by name only — under the reserve
  of the scratch's filesystem.
- *Restore*: `stage-restore` refuses unless the data volume has, besides the reserve, the peak of
  the whole restore: the staged set (≤ `unpacked_len`), the copy the apply makes of it at the next
  boot (≤ `unpacked_len`), the pre-restore safety copy of the current data (≤ its estimate) and that
  copy's verification scratch (≤ DB + WAL). `restore.sh` runs `hostops verify --for-restore` with
  the same rule **before it stops the app** (a restore test only prints a note); `restore.sh` also
  refuses when its private copy (`TMPDIR`) cannot hold the archive.
- *Apply* (boot; Codex R-M2): the same reserve (`backup.headroom`), no longer a fixed 64 MiB.
  Before the safety copy, and again after it and before the flag says `applying`, the boot checks
  the room it still needs (the copy of the staged set, each file rounded up to whole blocks, and the
  safety copy) + the reserve + one 8 MiB metering step. Short → a clean refusal: nothing changed, the
  current data stays, the staged set stays staged, a safety copy made by that attempt is removed (a
  restart loop does not accumulate copies). The safety copy and every copy of the apply (signing
  pair, transcripts, DB) are written under `write_budget`, so space another process takes after the
  last check stops the write at the reserve instead of at ENOSPC; the partial temporary is removed.
  Stopped while `applying`, the flag stays `applying` (the safety copy made before it stays too) and
  the boot refuses with one line (`the data volume ran out of room while applying the restore … the
  apply resumes`); no half-applied data is served. A resumed `applying` journal checks the work that
  remains (the copy of the staged set, minus the `.restoring` temporaries the steps delete first)
  before it writes anything. Each restart of a refused boot writes nothing, so a restart policy
  only repeats the check until space is freed.

**statvfs is advisory.** Every check above, and the metering, reads the free space of a filesystem
other processes also write: between two readings (at most 8 MiB of our own writes apart) another
writer can still take the reserve, and a refusal then comes from the kernel's ENOSPC, cleaned up the
same way. The reserve is a margin, not a guarantee. A hard guarantee needs storage isolation: the
data volume on its own filesystem or a project quota (XFS/ext4 `prjquota`, a size-limited volume),
so that nothing else can consume the gateway's space.

Stored `.wts` snapshots and the pre-restore safety copy are written without the in-app cap too (a
large volume's safety copy used to fail the apply) and read back with their own size and the free
disk as budgets.

**One acceptance for verify and stage** (Codex M1, rc6). `hostops verify` runs the staging's own
acceptance (`backup._preflight_wts`, shared with `_stage_wts`): the structural and database checks
**and** the target's recording and erasure rules of §12.11.4 at stage — the flag policy (a tracked
archive, or any encrypted-recording artefact, on a flag-off target is refused), recording membership
against the manifest and the DB, every included WTX generation in full, the journal against the
manifest, the DB and the live head. The live target is only read (`live_root`); the checks run in
the verify's private scratch. So an archive the staging would refuse is refused by verify, and
`restore.sh` refuses it before it stops the app. (The in-app verify route keeps its structural
check; its staging still applies these rules.)

**Publication prerequisites in the preflight** (Codex R-M3). Two things the staging checks only at
publication are knowable before the app stops, so `hostops verify` checks them too, read-only:
the target's restore journal (a flag in `applying` / `committed`, or a malformed one, means only
the boot's apply may finish it — the staging's `_refuse_active_journal`, read on the target without
the lock), and the final `restore.json` (`_restore_manifest_feasible`: built from the preflight's
tree as the staging builds it — the staged keys.wtk, the real sizes of the members written as
placeholders, the erasure summary, digests and generation of their fixed length — and refused when
it exceeds `RESTORE_MANIFEST_MAX`; the legacy import's verify does the same). With `--for-restore`
an unfinished journal is a refusal; a plain restore test notes it (the archive itself is fine). A
too-large manifest is always a refusal. Verify and stage cannot share a lock across the app's
shutdown, so the checks under the staging lock stay the authoritative ones: a journal that appears
after the preflight is still refused cleanly at stage.

**Pinned digest** (M5, `hostops verify|stage-restore --sha256`): stdin is hashed as it is read; the
digest is compared when the input ends, which the WTBK2 reader reaches before it accepts the last
chunk, so a different file is refused before anything is published. WTBK1 and 3.7 archives are
still read whole (≤ 2 GiB, as before): every WTBK1 written by earlier 3.8 release candidates
restores unchanged.

### 12.10.2 Incremental host backups: backup sets `WTBS1` (3.9.x)

Normative design, revision 3 (after the independent review of 2026-11-29 and its re-review of
`6bd07dd`; dispositions at the end). **Phase 1 (codec) implemented** (`gateway/app/backupset.py`, the chunk
primitive in `wtbk.py`), **phase 2 (keyless set store)** (`gateway/app/backupstore.py`) and **phase 3
(gateway side)** (`backup.py`, `ctlsock.py`) and **phase 4 (restore and the whole-set check)**
(`backupstore.build_bundle`, the bundle route in `hostops` / `backup.py`), notes at the end; phase 5
planned for 3.9.x. 3.9.0 ships the single-file
host archive of §12.10.1, a full copy of the volume every night. Host path only (`scripts/backup.sh`,
`scripts/restore.sh`, `hostops`). The in-app routes (download, scheduled `.wts`, cloud / SFTP / FTPS
upload, pre-restore safety copy) and the single-file host archive stay byte for byte as they are.
Where §12.10.1 or §12.11.3 differ for a set, this section wins; the owner answers and confirmed
decisions at its end win over this section.

*Why.* A sealed WTX generation never changes (§12.11.0: never renamed, truncated or rewritten; only
`retire` removes it), so after the first night almost every byte a host archive copies is a copy
it already holds. Production (2026-11): 274 recordings, a few GB, `WEBTERM_BACKUP_KEEP=2`, the
backup directory on the volume's filesystem: two full copies of every recording, rewritten nightly.

**Scope of the first version.** Local only. backup.sh never mirrors a set: with any off-host
destination configured (`WEBTERM_BACKUP_RSYNC`, `_FTPS` or `_REMOTE`) it writes the single-file
archive and says why. No single-file export of an index, no hash cache (owner answer 4), no
incremental chain, one writer-lock implementation, one read-only set verifier, one explicit
repair / GC operation.

**Model.** A **backup set** = a content-addressed store of sealed generations plus, per committed
run, one **self-describing index** that references them. Rejected: full + incremental chain (restore
replays links, one bad link breaks every later backup, erasure per link). Properties:

- An index is a complete backup on its own: DB, keys, journal, every non-sealed generation inline,
  and the exact list (gen id, SHA-256, length) of the sealed generations it needs. A restore reads
  one index and the objects it names; no other index.
- An index carries its own commit identity and object list under the passphrase. There is **no
  sidecar**: publishing the index is the commit, unlinking it is the deletion, and no state depends
  on two files agreeing.
- Objects are immutable, named by gen id + SHA-256 of the generation file, never reused by sid,
  plaintext equality or a shortened hash. An object lives while a **retained** index references it.
- Only **sealed** generations become objects. Live and recovered generations (with their captured
  prefix), legacy plaintext, the DB, `keys.wtk`, the signing pair and `erasures.wtj` stay index
  members, as today.
- Saves writes and space, not reads: the gateway's verify pass still reads every generation each
  night (§12.11.3 step 3; it also yields the SHA-256 the index records).

**Trust boundaries.**

- **Restore authority** = the index's WTS1, authenticated under the master key (MK). The passphrase
  layers give confidentiality and transport integrity only.
- **Retention authority** = the passphrase: rotation and GC read each index's directory (passphrase
  layer), never the MK. A passphrase holder can forge an index directory and make GC keep or delete
  objects: an availability risk only (a restore checks the directory against the MK-bound manifest),
  the same as that holder deleting files, and caught by the whole-set verification.
- **Live key boundary.** While the app runs, the only process that opens keys is the gateway. The
  set writer is a keyless helper that talks to the gateway's control socket; it holds the
  passphrase, never the MK, keys.wtk or any data file.
- **Independent evidence.** Host health's state (outside the backup directory) records, per set,
  the last committed `(seq, run_id)` and the last whole-set verification. A set's own files are
  never the only proof that something may be deleted.

#### Layout

```
WEBTERM_BACKUP_DIR/                       root, 0700, never a symlink; single-file archives live here
  webterm-<stamp>.wtbk | .tar.gz(.enc)    single-file archives (layout single, older runs; root's)
  .verify-XXXXXXXX/                       root, 0700: one whole-set-pass bundle at a time (below)
  sets/                                   THE SET ROOT: gateway uid, 0700 (phase-5 review H2)
   .webterm-backup.lock                   flock (Locks); created once, never rotated or replaced
   set-<set_id hex32>/                    one backup set, 0700
    SET                                   WTBS1 set header
    idx-<seq %012d>-<run_id hex32>.wtbi   index: WTBK2 content 2 (the commit)
    objects/<gg>/<gen hex32>.<sha256 hex64>.wtbo    WTBO1; gg = first 2 hex of the gen id
    objects/.bad/<object name>.<run_id hex32>       quarantined damaged objects
    .tmp/                                 writer temporaries

WEBTERM_BACKUP_STATE_DIR/                 root, 0700, never a symlink, never inside (or around) the
                                          backup directory: last-ok, no-progress (root's)
  set/                                    gateway uid, 0700: evidence.json, verify.json
```

Root (backup.sh, restore.sh) never writes, chowns, chmods or opens by path anything inside a tree
the gateway uid owns (`sets/`, `set/`, a builder's `w/`): it creates those directories itself directly
under a root-only parent, mounts them into the keyless containers, and takes a builder's bundle by
renaming it into a root-only directory and checking it (regular file, one link, the gateway uid's)
before reading it. In this section "the backup root" means `sets/`.

Files are created 0600 with `O_EXCL|O_NOFOLLOW`, relative to a pinned directory fd, and published
**without replacement** (link + unlink of the temp, as §12.10.1; never `rename` over a name).
Directories are created with `mkdir` (fails if the name exists) and fsynced in their parent before
anything inside them is published; a set directory without a valid `SET` holding only `.tmp/` is an
abandoned initialization (no index can exist before `SET`) and is removed by the next writer;
holding anything else, it is `damaged`. A symlink, a non-regular file or a name outside these
patterns is refused by every reader, named in host health, and **never deleted**. Volume generation
files are never hardlinked or reflinked into the store. `seq` (12 decimal digits, < 10^12; exhausted
→ a new set) is the commit order, `run_id` 16 random bytes; neither is a clock reading.

#### Formats (byte-exact; vectors in the appendix "v3")

**Common.** Integers little-endian unless marked BE. Passphrase = the exact UTF-8 bytes of
`WEBTERM_BACKUP_PASSPHRASE` (no normalization, as WTBK2). `scrypt(pw, salt, N = 2^log2_n, r, p, 32
B)`: writer parameters log2_n 16, r 8, p 1; reader limits exactly WTBK2's (`wtbk._check_params`:
log2_n 15–20, r ≥ 1, 1 ≤ p ≤ 4, 128·r·N ≤ 256 MiB), checked **before** the KDF. KDF count: one scrypt
for `K_set` per run; each index and each bundle is a WTBK2 with its own salt and scrypt; set
selection tries at most 16 `SET` files (more → refused). `HKDF(ikm, info)` = HKDF-SHA-256, salt =
32 zero bytes, 32 B output; `derive(k, L)` = `HKDF(k, L ‖ 0x00)` (keyring.derive). Randomness:
`secrets.token_bytes` only. **Chunk layer** (WTBK2's, exposed by `wtbk.py` as one primitive taking
the key, nonce prefix and header MAC, never copied): n = max(1, ⌈L / 2^20⌉) chunks; chunk i =
AES-256-GCM(key, nonce = prefix ‖ i u32 BE, AAD = hdr_mac ‖ i u32 BE ‖ final u8 (1 only for i =
n − 1)) of plaintext bytes [i·2^20, min((i+1)·2^20, L)); nothing after chunk n − 1. A zero-length
plaintext is one empty final chunk. File length = header + MAC + L + 16·n, checked against `fstat`
before any chunk is read. **Shared caps:** L < 2^52 for any file; a directory ≤ 2^20 entries; each
`plain_len` and their sum < 2^52; `wts_len` ≤ the WTS reader's `MAX_PLAINTEXT` budget of the route.

**`SET` (WTBS1, 100 B):** `"WTBS1" | ver u8 = 1 | kdf u8 = 1 | log2_n u8 | r u8 | p u8 | reserved
2 B = 0 | set_id 16 B | installation_id 16 B | created u64 (UTC ms) | salt 16 B | mac 32 B`; `K_set =
scrypt(pw, salt, …)`, `mac = HMAC-SHA-256(derive(K_set, "wt/v1/wtbs-hdr"), the 68 bytes before)`.
`set_id`, `salt` random at creation.

**Object (WTBO1):** header `"WTBO1" | ver u8 = 1 | chunk_log2 u8 = 20 | reserved u8 = 0 | set_id
16 B | gen_id 16 B | sha256 32 B | plain_len u64 | obj_salt 16 B` (96 B), `hdr_mac =
HMAC-SHA-256(derive(K_obj, "wt/v1/wtbo-hdr"), header)` (32 B), then the chunk layer with `key =
derive(K_obj, "wt/v1/wtbo-body")`, prefix = 8 zero bytes. `K_obj = HKDF(K_set, "wt/v1/wtbo" ‖ 0x00
‖ set_id ‖ obj_salt)`; `obj_salt` random per write, so each file has its own key and the fixed
prefix never repeats a (key, nonce). Plaintext = exactly the generation file's `phys_len` bytes;
`sha256` = their SHA-256; the name must repeat `gen_id` and `sha256`. Length = 128 + L + 16·n.

**Directory prefix (WTBM1)**, the start of both the index and the bundle plaintext: `"WTBM1" | ver
u8 = 1 | reserved 2 B = 0 | set_id 16 B | run_id 16 B | seq u64 | created u64 (UTC ms) | wts_len u64
| count u32` (68 B), then `count × (gen_id 16 B | sha256 32 B | plain_len u64)` sorted by gen_id,
unique. `set_id` = the `SET`'s; `seq` and `run_id` = the file name's.

**Index (`.wtbi`):** a WTBK2 (§12.10.1) with `content u8 = 2`; plaintext = the WTBM1 prefix, then
the WTS1 (`wts_len` B), nothing else: plain_len = 68 + 56·count + wts_len exactly. The WTS1 carries
content manifest `wts-content-3` = `wts-content-2` (§12.11.3) + generation state `external`
(`{gen, phys_len, sha256}`, never a member) + `set: {set_id, run_id, external_count,
external_bytes}`, all under the MK. A generation is `external` iff its pair is `included` and its
descriptor state in the VACUUM copy is `sealed`; everything else follows §12.11.3. Header
`unpacked_len` = the inner tar's size. The manifest's `external` list must equal the directory. A
passphrase-only reader (GC, retention) decrypts the first ⌈(68 + 56·count) / 2^20⌉ chunks only; each
is authenticated on its own (AAD binds the header MAC and index).

**Restore bundle (WTBK2 `content u8 = 3`, transient):** plaintext = the index's plaintext (prefix +
WTS1) followed by each object's plaintext in directory order; plain_len = 68 + 56·count + wts_len
+ Σ plain_len exactly; header `unpacked_len` = index `unpacked_len` + Σ plain_len. Fresh salt and
prefix per bundle.

**Who accepts which content byte.** Every existing reader (in-app restore, `hostops verify` /
`stage-restore` on a non-set input, 3.8 / 3.9.0 images) keeps `content = 1` only and refuses 2 and 3
at the header, before the KDF. `content = 3` is accepted only by `hostops verify` and
`stage-restore`, and selects the bundle route by the **authenticated** header (after its MAC);
`content = 2` only by the set reader (writer, bundle builder, GC). `wts-content-3` is accepted only
inside the bundle route, and `wts-content-2` is refused there.

#### Metadata visible without the passphrase (leakage contract)

| Visible to whoever reads the backup directory | single file | set |
|---|---|---|
| total size, run times | yes | yes |
| each sealed generation: gen id (= the volume's file name), SHA-256 of its (RK-encrypted) bytes, length ≈ compressed size, first-backed-up time | no | yes (object names, sizes, mtimes) |
| which generations a given index references | no | no (directory inside the passphrase layer); only inferable from mtimes and GC |
| number of indexes, their seq order | no | yes (names) |
| when a generation stops being referenced (erasure, purge, recompaction: indistinguishable) | no | yes (GC) |
| sid, kind, created time, contents, DB | no | no (inside WTBO1 / the index, and under RK / MK) |
| installation id; linkage between sets of the same installation (a new set after a passphrase change repeats the gen ids and digests) | no | yes |

The passphrase hides object bytes, not this metadata, and does not authenticate a recording (only
the MK path does). The same facts are visible to whoever reads the volume (§2 N4); sealed objects
never change, so repeated observation adds nothing to the §12.11.14 length oracle. The operator
guide states the table. Keyed object names are a later option.

#### Writer

`hostops set-backup --set DIR`, started by backup.sh in the app image, under backup.sh's
`.deploy.lock`; the helper takes the set lock itself.

- **Live app (socket only):** `docker run --rm --network none --user <gateway uid>` with
  the set root (`WEBTERM_BACKUP_DIR/sets`) rw and **only `DATA_DIR/.ctl`** mounted read-only (`--mount
  type=volume,…,volume-subpath=.ctl,readonly`, or a read-only bind of the volume's mountpoint +
  `/.ctl` on the local driver; confirmed by Stefan). No MK mount, no MK env, no other part of the
  volume; the passphrase comes as a read-only mounted file (`WEBTERM_BACKUP_PASSPHRASE_FILE`, never
  `-e`: Config.Env is readable through the docker socket proxy). Neither mount possible → single-file archive
  (`docker exec`, as today) with the reason. Never a live data mount.
- **App stopped:** as today's stopped route (`docker run`, volume rw, MK, boot lock,
  `backup_snapshot` in process) plus the backup directory; the same writer with an in-process source
  implementing the four calls below and the same deadline.

**Control socket additions.** Allowlisted keys; a request without `layout` is today's protocol byte
for byte. Peer check (SO_PEERCRED: uid 0 or the gateway uid), framing, 2 connections and the shared
snapshot slot are today's.

- `snapshot.start {profile: "portable", recordings, layout: "set", set_id, run_id}` (both hex32,
  required with `layout`): the gateway takes step 1 (barrier, VACUUM INTO, pins), runs the verify
  pass (every generation `verify_generation_fd` under its RK; the SHA-256 per generation), writes the
  core spool (all members except externals, `wts-content-3`), and runs `verify_spool` on it in full
  under the MK, which also checks the manifest's external list equals the verify pass's. Answer:
  `size, sha256, unpacked` as today + `installation` (hex), `external` (count), `external_bytes`,
  `external_digest` = SHA-256 of the canonical directory (count u32 ‖ entries), `deadline_ms`
  (remaining). The spool admission is today's (estimate + 10 %, half the filesystem, headroom), and
  the ready set spool counts against `MAX_SPOOLS`.
- `snapshot.objects {snap, after: gen hex32 | "", limit 1–256}` → `{items: [[gen, sha256, len]…],
  more}` in gen order, answer frame ≤ 64 KiB. The helper recomputes `external_digest` over all pages
  and refuses on a mismatch.
- `snapshot.object {snap, gen, offset, length 1 B–1 MiB}` → header frame + data frame, like
  `snapshot.read`. At most **one open object per snapshot**: `offset = 0` opens `gen` through
  `_open_gen` (ledger inode check; closes any other), every later read must start at the previous
  end, never past `phys_len`; the bytes are re-hashed and the read that reaches `phys_len` sends its
  data frame only if the hash equals the verify pass's (else error `changed`). Only gens of this
  snapshot's list, each served at most once from 0 to its end; total ≤ `external_bytes`.
- `snapshot.release {snap}`: everything below is freed.

**Holder lifetime.** In layout `set` the `BackupSnapshot` (pins, the DB copy) is **owned by the
ready-spool record**, not released when the worker finishes the core as in today's layout. It is
freed exactly once (`BackupSnapshot.release`, idempotent: the open object fd closed, pins dropped,
spool and DB copy unlinked) on: `snapshot.release`, disconnect, the janitor's expiry, a deadline
miss, and a worker that completes after its snapshot was cancelled. **One immutable deadline** =
step-1 start + `BACKUP_HOLD_SECS` (600 s), checked by the verify pass, `verify_spool`, paging, every
frame write (each bounded by min(`WRITE_SECS`, remaining)) and every object read; 60 s idle between
requests as today. Beyond it → aborted, nothing published. Pinning is never extended. A `changed`
generation aborts the run (the core is already sent; no rebuild). Snapshots belong to their
connection (another connection's `snap` → error, close).

**Progress.** Objects are published in gen order and reused by later runs, so a first full copy
that does not fit converges **only if** step 1 + verify pass + core leave time for some payload.
Every run reports its phase times; three consecutive runs with no new object published raise a
health alarm ("set mode cannot finish inside the pin budget"), with the operator's choices: a
backup with the app stopped, or `WEBTERM_BACKUP_LAYOUT=single` (which has the same budget and
also needs the verify pass inside it). The budget is not raised.

The copy is a snapshot **at the DB cut**: an erase during the run removes the live RK but not the
backup's copy; retention counts from the cut, and the restore's journal recheck decides.

**Order.** Outcomes: **refused** (exit 3) = known uncommitted, nothing published; **uncertain**
(exit 4) = a failure at or after the index link (e.g. its directory fsync): the next run
re-inspects, never assumes either way; **committed** (exit 0).

1. Set lock exclusive (non-blocking; taken → refused). Pin the root dirfd. Scan every `set-*`
   (structure of `SET`, every name). An I/O error → refused (never a new set on an unreadable
   filesystem). Up to here and in step 5 the writer only reads or unlinks.
2. Choose the set: exactly one `set-*` whose `SET` MAC verifies → current; two → refused; none → a
   new `set_id` (not yet written), and health warns that no set opened with this passphrase. A
   structurally valid set whose MAC fails is **inactive**; a structurally invalid one **damaged**.
   Draw `run_id`; `seq` = 1 + max(the highest `idx-*` seq in the set, the last committed seq in host
   health for this set).
3. `snapshot.start` (with `set_id`, `run_id`) and `snapshot.objects`, or the in-process source.
4. Installation check: `installation` must equal the current set's `installation_id`, and no
   `set-*` may carry another installation's id → else refused (confirmed decision 1).
5. Cleanup and repair under the lock: unlink `.tmp/` entries; an abandoned set initialization;
   then **reuse check**: every external entry whose object exists gets the shallow check (name,
   regular, header MAC, header fields = the entry, file length = the formula), and every object
   named damaged in the latest whole-set report (passed by backup.sh from host health's state)
   gets the deep check (re-verified here, the report is only a hint). A failure is **structural
   damage**: quarantined (link to `.bad/<name>.<run_id>` → fsync `.bad` → unlink the original → fsync the shard) and the entry becomes a new object of this
   run. Damage in a reused object therefore never blocks the commit that repairs it.
6. **Admission**, before the first allocation: new objects = entries with no object. W = len(index)
   + Σ len(new objects) + 1 MiB metadata (+ `SET` and the directories of a new set); inodes = new
   objects + new directories + 16. Refused unless free − W ≥ R and free inodes ≥ that count. R =
   `backup.headroom` of the backup filesystem, or of the volume's filesystem when they share a device
   (unknown = shared, as `estimate`); already-allocated files (the spool) are in `free`, never added.
7. Create the set if new: `mkdir set-<id>` → fsync root; `.tmp/` → `SET` → fsync → no-replace link
   → fsync the set dir. `mkdir` `objects/` and each new `<gg>/`, each fsynced in its parent before
   the first object in it is published.
8. Index temp in `.tmp/`: the WTBM1 prefix (from the verified directory) and the core via
   `snapshot.read` as WTBK2 content 2 (the last chunk only after the SHA-256 matched). Each new
   object (gen order): `.tmp/` file streamed from `snapshot.object`, hashed (= sha256 and length),
   fsync, no-replace link into `objects/<gg>/`, fsync the shard. An existing object is never
   rewritten.
9. `snapshot.release`. The helper verifies **its finished files from disk** (the fds it wrote,
   reopened by dirfd + name, `fstat` identical): the index temp in full (header MAC, every chunk,
   final, EOF; prefix = the directory; WTS1 SHA-256 = the gateway's `sha256`) and every new object
   deep (the same + plaintext SHA-256 and length = the entry). The gateway verified those exact
   plaintext bytes under the MK / RK; the helper proves the files hold them.
10. **Commit**: fsync the index temp → no-replace link `idx-<seq>-<run_id>.wtbi` → fsync the set dir
    → record `(seq, run_id)` in host health. A failure after the link is **uncertain**.
11. Retention and GC (below). The weekly whole-set pass is **not** part of this order.

The live helper opens nothing under its `.ctl` mount but `backup.sock` (a real-container test traces
it). backup.sh: one host-health record; its early `estimate` check is replaced in set mode by step 6.

#### Whole-set verification (owner answer 2): its own command

`backup.sh --verify-set` (and `restore.sh --verify` for one index) is **read-only** and independent
of any backup: it runs from its own timer (`webterm-backup-verify.timer`, daily; it acts only when
the last successful pass is `WEBTERM_BACKUP_DEEP_DAYS` = 7 days old or unknown, UTC), from the
nightly backup.sh **before** its writer (so a failing writer never prevents it), or by hand.

For every committed index of the current set, newest first, **serially**: the bundle builder
(shared lock, below) writes one bundle into a private directory under the backup root and prints
`index <name> run_id <hex> sha256 <hex>`; backup.sh runs `hostops verify --sha256 <that>` (the
restore's own acceptance against this volume: `docker exec` live, `docker run` read-only stopped);
the bundle is deleted before the next one. Peak = one bundle + one verify scratch, both checked
before each index (shared device: together). Shared objects are read once per index (no
deduplication: every per-index descriptor check happens). The report (written by backup.sh into
host health's state, never into the set) names the set, each index checked by `seq` and `run_id`,
and one outcome per index:

| Outcome | Meaning | Action |
|---|---|---|
| `ok` | restore acceptance passed | the index is the last known-good if it is the newest `ok` |
| `ok-quarantine` | accepted; continuity unproven, restore would quarantine | reported, not damage |
| `structural` | an object or the index fails at the passphrase layer, or is missing | the next writer re-verifies and repairs (step 5) |
| `needs-original-key` | authentic, but its WTS1 is under another MK id (rotation) | reported; never quarantined |
| `refused-policy` | journal, key or target-policy refusal | reported; never quarantined |
| `skipped: space` / `skipped: lock` | not checked | the pass is not successful |

The pass is successful only if every committed index was checked and none is `structural`. Inactive
sets (another passphrase) are outside it and reported as such. Between passes, payload-only damage
in a reused object (shallow-clean) can go unseen for up to 7 days; the retention rule below keeps the
last known-good index through that window.

#### Locks

One order everywhere: **`.deploy.lock`** (backup.sh / restore.sh, whole run) → **set lock**
(`<root>/.webterm-backup.lock`, flock) → the data directory's `.lock` / `.maint.lock` (hostops, app
stopped) → `.restore.lock` (staging). The gateway's barrier and snapshot slot never wait on the set
lock, so no cycle. Every container that takes the set lock mounts the **backup root** (rw for the
writer, read-only for the builder), opens the existing lock file through the root dirfd
(`O_NOFOLLOW`, regular, the same inode as last seen by `fstat`), flocks it (shared works on a
read-only fd), then pins the set dirfd. Exactly one acquisition per process; a parent never holds
it for its child. The writer creates the lock file once (`O_CREAT|O_NOFOLLOW`, 0600) and nothing
unlinks or replaces it. **Exclusive:** writer, `--set-gc`, `--retire-set`. **Shared:** the bundle
builder (restore, `--verify`, `--verify-set`), held for one bundle. restore.sh holds it only while
building, so never with a stopped app. A **copied set** restored from a read-only location without
a lock file is refused unless the operator passes `--unlocked-copy` (nothing may write the copy
meanwhile); a lock file is never created on a read-only root and never taken on an unrelated
inode. A consistent copy: `flock -s <root>/.webterm-backup.lock rsync -a <root>/set-<id>/ <dest>/`.

#### Space budget by phase

| Phase | Where | Peak need above the reserve R |
|---|---|---|
| gateway spool (live) | volume fs | today's spool admission (estimate + 10 %), the core only |
| writer, steps 7–10 | backup fs | W and the inodes of step 6; a repaired object is a new object of the run |
| retention / GC | backup fs | none (unlinks only); the transient peak is KEEP + 1 indexes (+ 1 last known-good) |
| bundle | restore's private dir, or a private dir under the backup root | 88 + P + 16·⌈P/2^20⌉, P = 68 + 56·count + wts_len + Σ plain_len |
| `hostops verify` / staging of the bundle | volume fs | today's `_verify_scratch` / `restore_space_need(unpacked_len)` with the bundle's `unpacked_len` (the preflight writes every WTX in scratch, as for a single file); checked before the stop and again by stage |
| apply | volume fs | today's `_apply_space`, rechecked at apply |

When two phases share a device they are checked **together** (bundle + verify scratch in a weekly
pass or a restore; spool + writer). Every writer is metered (`backup.write_budget(R)`). Steady state
of a set ≈ S (sealed bytes) + the bytes retired during the last KEEP committed runs; a recompaction
wave (§12.11.14) holds v1 and v2 generations, up to ≈ 2·S, until the last index taken before it
retires, on the same filesystem as the volume's own recompaction peak when they share a device.
Single-file mode: KEEP × the archive. The weekly pass costs KEEP × (one full read + one bundle
write + one verify scratch) per week, serially.

#### Retention and garbage collection

Under the exclusive lock, after a commit:

1. **Read the roots.** For every `idx-*` of the current set: the WTBK2 header MAC, the length
   formula, and the prefix chunks (WTBM1: `set_id`, `seq`, `run_id` = the name, a sorted unique
   directory within the caps). Any failure or unreadable index = **doubt**. Also doubt: the last
   committed `(seq, run_id)` recorded in host health is absent; a gap in the seq range between the
   oldest and newest present index (deletion goes oldest first, so a gap means a lost index). An
   unknown name is reported, never doubt-clearing. A doubt clears only when the doubtful seq is below
   the oldest retained index (it would have rotated out anyway) or the operator acknowledges it
   (`--set-gc --accept-loss <seq>`).
2. **Rotate.** With no doubt: keep the newest KEEP indexes (the one just committed always among
   them) **and** the last known-good index while the last whole-set pass failed, is overdue (> 8
   days) or found `structural` damage in an index newer than it. Delete each other index, oldest
   first: unlink → fsync the set dir. With doubt: no index is deleted.
3. **GC**, only with no doubt and after step 2's deletions are durable: roots = the union of the
   directories of the indexes that remain, all read in this sweep; every object and `.bad` entry
   whose name is not a root is unlinked, then each shard dir fsynced. Any doubt → GC skipped.
4. **Single files** (top level, the layout's names, regular files only): once the current set holds
   KEEP committed indexes, they are deleted (oldest first); before that the newest KEEP − n stay.
   Healthy single files are never counted as damaged because a set is.
5. **Inactive and damaged sets are never deleted automatically** (their roots cannot be verified):
   health reports their bytes and age, and the operator retires one by name with `backup.sh
   --retire-set <set_id>` (exclusive lock; deletes only the layout's names, then the known
   directories; anything unknown keeps the set and is reported).

`backup.sh --set-gc [--accept-loss <seq>]` is the no-spool space recovery: steps 1, 2 (choose,
read-only), the installation check against the id that `hostops installation` reports read-only
(live `docker exec`, stopped `docker run` read-only), step 5's cleanup, then Retention steps 1 and 3.
No snapshot, no new commit, so **no rotation** (step 2 skipped).

In single mode (fallback) backup.sh rotates single files as today and never deletes a set.

**What retention guarantees.** It is not a physical erasure deadline. An object leaves the disk at
the first **successful GC** after the last retained index referencing it is deleted, so the bound
counts successful, doubt-free runs, not nights. It is extended by failed runs, doubt, the last
known-good exception, inactive or damaged sets until the operator retires them, and an unavailable
filesystem. Health shows retained bytes by category (referenced, unreferenced, `.bad`, inactive and
damaged sets, single files) and the runs since the last successful GC.

#### Restore: one path

`restore.sh <set>/idx-….wtbi` (a `.wtbi` in a directory with a `SET`) is the set route; anything
else is today's route.

1. **Bundle** (the pin): a keyless `docker run` (`--network none`, the backup root read-only,
   restore.sh's private directory rw, the passphrase) runs `hostops set-bundle`, shared lock, set
   dirfd pinned. The index and each listed object are opened once by dirfd + name (`O_NOFOLLOW`,
   regular), and every check, hash and copy reads **that fd**: the index in full (header MAC, every
   chunk, final, EOF, prefix = name), each object deep (header = entry, every chunk, final, EOF,
   plaintext SHA-256 and length = the entry). The bundle is written (metered) into the private
   directory, then the lock is released. restore.sh hashes it; from here on nothing reads the set.
2. `hostops verify --for-restore --sha256` (before the stop) and `stage-restore --sha256` (after)
   read the bundle as they read a WTBK2 today. **Bundle route**, explicitly:
   - `_Pinned` source → WTBK2 `Reader`; header MAC verified; content 3 selects this route.
   - Read exactly 68 B, then exactly 56·count B: magic, version, reserved = 0, caps, sorted unique
     gens; plain_len = 68 + 56·count + wts_len + Σ plain_len **before** any further byte.
   - The WTS1 is read through a **bounded substream of exactly `wts_len` bytes**: its EOF is the
     substream's end, the outer reader stays open; `wts.Reader.finish()` must consume the substream
     exactly (short or long → refused). `_verify_wts` runs on it with the bundle flag, so the content
     parser takes `wts-content-3` here and nowhere else; the members are validated as
     `wts-content-2`'s minus the externals.
   - **Materialization** (the one new step, between the container check and the erasure / recording
     rules): the directory = the MK-authenticated manifest's `external` list exactly, `set_id` /
     `run_id` = the manifest's `set`; each gen resolves to exactly one descriptor in the copied DB
     (unique across the archive), state sealed, the same `phys_len`, its pair `included`; the slot
     `transcripts/<sid>.<kind>.<gen>.wtx` is derived from that descriptor and is not a member;
     members and externals partition what `wts-content-2` would list. Each plaintext (exactly
     `plain_len` B) is written to its slot (`O_EXCL`, metered), hashed, = sha256.
   - Then: actual tar size + actual Σ = the header's `unpacked_len`; the WTBK2 reader's `finish()`
     (final chunk, then EOF of the source), which is where `_Pinned` compares the digest. The route
     returns only after both, so before `_stage_publish`; the hostops-level `finish()` after it adds
     nothing new.
   After it, the tree is exactly what a single-file archive of that night yields, and **everything
   else is unchanged**: every WTX verified in full against its descriptor, recording membership,
   the erasure plan on the archive's own journal, intents, quarantine and the live destinations
   (`_erasure_stage`), `wt-restore-1` with canonical names and standard hashes, `_stage_publish`
   (the previous staged set kept on failure, `StageProgress` separating refusal from uncertainty),
   `_apply_protected` with its recheck, `rebind_restored_sync` and `write_receipt(gen, "protected")`
   on both apply branches, so the MQTT hold (INV-15) applies with no set-specific code. The apply ID
   stays the staging's; no receipt is stored in a set.
3. Space: the bundle phase and today's checks, all before the stop, and again at stage.

**Erasure (INV-14).** A set is never evidence of continuity and **creates no erasure destination or
attestation**; it does not change the retention of current artifacts (pre-erasure RK copies, pinned
v1 generations follow their existing rules). The index's own journal and copied intents are backup
evidence exactly as a single file's. An index taken before an erasure still holds the RK and its
objects: the restore's erasure plan (J_v, destinations, threshold, intents, quarantine) tombstones it
on the same volume, quarantines it on a fresh host without proof (never auto-released), and any
authentic branch's erasure wins before a recorder or reader gets an RK; the stage-to-apply recheck
catches an erase between the two. Indexes taken after the erasure reference none of its generations.
Outside EverShell, an old index + the passphrase + the MK decrypt a recording that was erased since;
retention limits only the copies kept here, and revokes nothing already copied away.

#### Recompaction

Old indexes keep the exact v1 objects; new indexes reference the new v2 ones (identity =
authenticated descriptor, gen id and hash; nothing else); both stay until the last old index
retires. A damaged v1 object whose generation no longer exists live cannot be repaired from its v2
replacement: the affected indexes are reported `structural`, never rewritten.

#### Host health

Times in UTC. **Capture** (`backup`, per run): `layout` (`set` | `single`, and why single ran),
`result` (`committed` | `uncertain` | `refused`), `repaired` (objects), `retention` (`ok` | `held:
<reason>`), `gc` (`ok` | `skipped: <reason>`), `objects_new`, `bytes_new`, `objects_reused`, phase
times, retained bytes by category. **Restore test** (`backup-verify`, per whole-set pass): `ok` |
`failed` with the per-index outcomes above, scope, `last_ok`, and the last known-good index;
overdue (> 8 days) is a warning. The two never stand in for each other: a committed backup or a
shallow pass is not a passed restore test.

#### Compatibility

- **Reading:** WTBK1, WTBK2 `content = 1` and 3.7 archives restore exactly as today (fixtures kept).
- **Mode:** `WEBTERM_BACKUP_LAYOUT=set|single`, default `set` for protected volumes (owner answer 1)
  when the image has the capability, no off-host destination is set and the live mount is possible;
  legacy volumes keep the 3.7 tar.
- **Script / image pairing:** both scripts ask `hostops capabilities` (new; `set: 1`). Without it:
  backup.sh writes a single file with a note; restore.sh refuses a set index ("this app image cannot
  restore a backup set"). A 3.9.0 backup.sh with a new image: single file, unchanged.
- **Downgrade:** a 3.8 / 3.9.0 reader refuses content 2 and 3 at the header (`bad-content-type`),
  before the KDF. From a healthy running volume, take one `WEBTERM_BACKUP_LAYOUT=single` backup before
  going back. A **historical** set whose source volume is gone needs a set-capable image (the version
  that wrote it or later) as the recovery image; export stays deferred. INSTALL documents both.

#### Implementation plan (3.9.x)

Each phase: its tests green, `PY=… scripts/run-tests.sh ci`, then an independent code review before
the next. New suite `tests/backupset_test.py` (`CI_TESTS` + the CONTRIBUTING count, same commit).

1. **Codec.** `wtbk.py` chunk primitive + content allow-list per caller; WTBS1 / WTBO1 / WTBM1, the
   index and bundle framing, shared caps. Tests: the appendix vectors byte for byte; tamper per
   field; limits before the KDF; the negative list of the appendix; existing WTBK2 / WTBK1 vectors
   unchanged.
2. **Set store, keyless.** Layout, set choice, reuse check and repair, admission, publication,
   roots and doubt, rotation, GC, `--set-gc`, `--retire-set`, locks, against a fake source. Tests:
   crash and fsync failure at every barrier of steps 5–10 and of rotation / GC → converges, no
   retained index loses an object; **lost newest index** (health has its seq) and **lost middle
   index** (gap) → doubt, nothing deleted; lost oldest index → nothing else changes; a damaged index
   head → doubt; a corrupted reused object → repaired in the same run; inactive and damaged sets
   never deleted; foreign installation, two sets, > 16 sets, unreadable `SET`, abandoned init,
   unknown names; inode exhaustion; KEEP 1–3 with the known-good exception; lock contention (writer
   / writer, writer / builder), read-only root without a lock file.
3. **Gateway side.** `wts-content-3` writer and `verify_spool`; socket ops, holder lifetime and the
   deadline; in-process source. Tests (`txbackup_test`, ctlsock): paging and digest, one open
   object, sequential offsets, foreign `snap`, `changed`, deadline hit inside one long read, idle,
   disconnect, janitor expiry, late worker, spool-slot accounting, deferred retire during the run, a
   concurrent recompact and erase, a live generation inline then sealed next run; a request without
   `layout` byte-identical. Produces the **authenticated `wts-content-3` / bundle fixture** phase 4
   needs. *Security review: the socket boundary.*
4. **Restore and whole-set verify.** Bundle builder; bundle route and materialization. Tests:
   `wts_len` off by ±1, hidden trailing bytes, a valid prefix followed by another bundle, directory
   ≠ manifest, duplicate gen, missing, truncated, bit-flipped, misnamed, symlinked, other-set and
   swapped objects → refused with nothing staged, before the stop; restored tree identical to a
   single file of the same night; `erasure_test`: an erased recording whose object is still in the
   set (same volume → tombstone; fresh host → quarantine), remote authentic fork, erase between
   preflight and apply; both receipt branches on a set restore, including loss after the committed
   flag and before the receipt fsync; MQTT hold after apply (env-enabled); wrong-key boot touches
   neither staging nor receipt; verify outcomes, including `needs-original-key` after a key
   rotation. *Review: INV-14.*
5. **Scripts.** backup.sh / restore.sh set mode, capabilities, off-host fallback, `--verify-set` and
   its timer, `--set-gc`, `--retire-set`, health records. Tests: `host_backup_script_test` (mode
   choice, fallbacks, verify before the writer, `KEEP_DAYS` never touching a set), restore.sh refusal
   on an old image. Real containers (disposable stack, no Traefik labels, never production): ≥ 300
   recordings v1 + v2 with one live; three runs with `KEEP=2` (bytes and time vs single); live helper
   through the `.ctl`-only mount, peer check, its opens traced with external-file, env and in-volume
   keys; `kill -9` at each step; size- and inode-limited backup filesystem, same and separate device;
   newest and oldest index restored on the same and a fresh volume (supported image, original keys);
   lost newest / middle index; a damaged reused object blocking nothing; weekly verify after a key
   rotation; new-script / old-image refusal; `ci-local.sh backup` extended. *Release acceptance:
   both reviews' lists, then the set default.*
   **Ownership (from the phase-2 re-review, N3; changed by the phase-5 review, H2):** the set root
   `WEBTERM_BACKUP_DIR/sets` and every set in it are owned by the gateway uid (the set writer refuses
   a set owned by another uid, `set-owner`); `WEBTERM_BACKUP_DIR` itself stays root's and holds the
   root-written single-file archives, which backup.sh rotates itself. backup.sh creates `sets/`
   (and `STATE_DIR/set/`) under the root-only parent and refuses a backup directory not owned by root.

**Later:** off-host set mirror (rsync / rclone, delete sequencing), the gateway hash cache, a
streaming WTX check without scratch, deduplicated whole-set reads, single-file export of an index,
keyed object names.

#### Implementation notes (phase 1, codec)

`gateway/app/backupset.py` (WTBS1 / WTBO1 / WTBM1, index and bundle framing, names, caps) over
`wtbk.ChunkWriter` / `ChunkReader`, the one chunk layer WTBK2 and WTBO1 share (`wtbk.Writer` /
`Reader` are now thin subclasses; the v1 `WTBK2` vector and every existing suite unchanged). The
appendix v3 vectors are reproduced byte for byte by `tests/backupset_test.py`. Points the text left
open, resolved strictly:

- **Allow-list API.** `wtbk.Reader(…, contents=(1,))` and `parse_header(head, contents=(1,))`: the
  default is content 1, so every existing caller (in-app `backup.decrypt`, `hostops`) refuses 2 and 3
  at the header with `bad-content-type`, before the KDF. After the MAC, `Reader.content` is the
  authenticated byte the bundle route dispatches on. `IndexReader` passes `(2,)`; the bundle route
  passes `(1, 3)` and `BundleReader` refuses anything but 3. An empty or unknown allow-list is refused.
- **Cap for content 1.** The shared cap `L < 2^52` applies to content 2 and 3 and to WTBO1. Content 1
  keeps its earlier bound (`plain_len ≤ 2^52`), so the single-file format is unchanged byte for byte
  and in what it accepts.
- **`file_len`.** Optional on `wtbk.Reader` (checked after the header parse, before the KDF), required
  by `IndexReader` and `ObjectReader` (the caller's `fstat` of the pinned fd).
- **Object check order:** structure (magic, version, chunk size, reserved, `plain_len < 2^52`) →
  `file_len` = 128 + L + 16·n → header MAC with K_obj from the **SET's** set_id → header set_id = the
  SET's → `expect` (name and directory entry) → chunks → plaintext SHA-256 at `finish()`. A
  foreign-set object therefore fails at the header MAC, as the appendix lists.
- **Writers check before the final chunk.** `ChunkWriter.close(check=…)` runs a check after the length
  check and before the chunk with `final = 1`: `ObjectWriter` (plaintext SHA-256 = the declared one),
  `IndexWriter` (WTS1 SHA-256 = `wts_sha256`, a required argument: step 8 "the last chunk only after
  the SHA-256 matched"), `BundleWriter` (each part's SHA-256 at its boundary). A failed check leaves
  a broken writer and a file without a final chunk.
- **seq.** `1 ≤ seq < 10^12` in names and directories (the first index of a set is 1; seq 0 refused).
- **Directory read.** After the 68-byte head, `68 + 56·count + wts_len > plain_len` is refused before
  the entries are decrypted; the exact formula (index, or bundle with Σ) after them, before any WTS1
  byte. The 56·count entries are read in ≤ 1 MiB batches, checked as they arrive (cap, order,
  uniqueness, count, Σ) and kept as **one raw buffer** (`Directory.entries` is a read-only sequence
  over it with a binary `find`; review M1: no Python object per entry, ≤ 56 MiB at the 2^20 cap).
- **Required arguments** (review L2): `IndexReader(…, set_id, seq, run_id, max_wts)`,
  `ObjectReader(…, expect)` (a 3-tuple; `plain_len` may be None when only the name is known),
  `BundleReader(r, set_id, max_wts)`, `read_directory(…, set_id, seq, run_id)`. A missing argument is a
  `TypeError`, a None where a value is needed `bad-reader-args`.
- **Hash under the lock** (review L1): `ChunkWriter.write` copies each ≤ 1 MiB part once and gives
  that copy to the `_absorb` hook and to its buffer under its lock; the index and bundle writers hash
  there, so the checked bytes are exactly the encrypted ones. A hook that raises breaks the writer.
- **Bundle set_id.** `BundleReader(r, set_id=None, …)`: the restore route has no `SET`, so the directory's
  set_id is taken as read and compared with the MK-authenticated manifest at materialization (phase 4).
- **Bundle `unpacked_len`** (review L4): refused (`bad-unpacked-len`) when smaller than Σ plain_len,
  right after the directory; `BundleReader.index_unpacked_len` = the difference, the size phase 4
  compares with the tar it reads.
- **Ids.** `make_set` takes `set_id` from the caller (`backupset.new_id()`, `secrets` only) and draws
  the salt itself; it applies the reader's scrypt limits to its own parameters.
- **Refusal codes** (`WtbkError.reason`; `SetError` is a subclass): `bad-set-length`, `bad-magic`,
  `bad-version`, `bad-kdf`, `bad-kdf-params`, `bad-reserved`, `bad-chunk-size`, `bad-content-type`,
  `bad-header-mac` (a SET whose MAC fails = inactive), `bad-file-length`, `too-large`, `truncated`,
  `trailing-bytes`, `bad-chunk`, `bad-set-id`, `entry-mismatch`, `object-digest`, `wts-digest`,
  `truncated-directory`, `bad-dir-magic`, `bad-dir-version`, `bad-dir-reserved`, `bad-seq`,
  `too-many-entries`, `unsorted-directory`, `duplicate-gen`, `bad-plain-len`, `name-mismatch`,
  `bundle-order`, `bundle-incomplete`, `unconsumed-plaintext`, `bad-name`, `bad-unpacked-len`,
  `bad-reader-args`.

#### Implementation notes (phase 2, keyless set store)

`gateway/app/backupstore.py`: the writer's steps 1–11, retention and GC, `set_gc` (`--set-gc`),
`retire_set` (`--retire-set`) and the set lock, against a **source** with the four socket calls. It
holds the passphrase only and calls nothing that opens keys (no master key, keys.wtk or data file is
read; it imports the codec and `backup`'s space helpers). `tests/backupstore_test.py` runs it against
a fake source (a fast KDF stands in for scrypt there; the formats are proved by `backupset_test`), as
root and as an unprivileged user (umask 022). Revised after the independent review of phase 2
(H1, M1–M5, L1–L7); the rules below are the revised ones.

**Interface for phase 3** (the socket client and the in-process source implement exactly this):

| Call | Returns | Writer's use |
|---|---|---|
| `start(set_id, run_id)` | dict: `size`, `sha256` (32 B), `unpacked`, `installation` (16 B), `external`, `external_bytes`, `external_digest` (32 B), `deadline_ms` | checked for type and length; `size` < 2^52; `deadline_ms` an int in 1–600 000 (the gateway's `BACKUP_HOLD_SECS`), else refused |
| `objects(after, limit)` | `(items, more)`, items = `[(gen 16 B, sha256 32 B, len)]` in gen order | pages of 256; strictly increasing across pages; packed into one raw buffer; count, Σ and the digest recomputed and compared |
| `read(offset, length)` | core (WTS1) bytes, length ≤ 1 MiB | sequential from 0 to `size`; an empty answer before the end → refused |
| `object(gen, offset, length)` | generation bytes | only the **new** entries, gen order, each once, offsets sequential from 0 |
| `release()` | — | called once, after the last object and before the disk verification (step 9), and on every exit path |

- **`after` mapping.** The store passes `after = None` for the first page and the last gen as 16
  raw bytes after it; gens and digests are `bytes` throughout. The socket protocol carries `after` as
  `""` / hex32 and gens / digests as hex: the phase-3 client converts both ways and refuses anything
  that is not exactly that (case, length).
- **Deadline.** The gateway enforces its own immutable deadline. The writer, independently, takes
  `deadline_ms` from `start` as the remaining budget and checks it before and after every `objects`,
  `read` and `object` call; past it the run is refused, nothing published. `start` itself is bounded
  by the client's own timeout (phase 3).
- **Errors.** Any exception from the source (a `changed` generation, the deadline, a closed socket,
  a protocol error of any type) before the index link is a refusal.
- **UID.** A set is written by one uid: the gateway's, on the live path (`--user <gateway uid>`) and
  on the stopped-app path alike. A current set whose directory belongs to another uid is refused with
  `set-owner` (mixed owners would leave files GC cannot remove); files are 0600, directories 0700.

**Entry points.** `write_run(root, passphrase, source, keep, evidence, verify_state, damaged_hint,
reserve, accept_loss, accept_names, ops)` → `Report` (`result` committed / uncertain / refused, `reason`,
`repaired`, `objects_new`, `bytes_new`, `objects_reused`, `retention`, `gc`, `doubts`,
`cleared_doubts`, deletions, `moved_indexes`, inactive / damaged / unknown names, phase times: the
host-health capture fields). It never raises for a refusal or an uncertain outcome, whatever the
exception (a missing or symlinked root included). `set_gc(root, passphrase, keep, installation, evidence,
accept_loss, accept_names)`, `retire_set(root, passphrase, set_id, evidence, force_opens,
force_recent)`,
`SetLock(root_fd, exclusive, unlocked_copy)` for the bundle builder (phase 4). `evidence` = host
health's per-set record: the last committed `(seq, run_id)` and its time, the **floor** and the
**lost** / **acknowledged** seqs (below); format version 3 (`{"v": 3, …}` per set, `lost` / `acked`
as ranges), versions 2 and 1 (`[seq, run_id, time]`) still read. `Evidence` is a file-backed reference implementation (phase 5
keeps it in host health's state). `verify_state` = the last whole-set pass (`ok`, `when`,
`known_good`, `structural_newer`); since the re-review only `known_good` changes retention. `damaged_hint` = gen ids the last whole-set report
named damaged. `reserve` = R (phase 5 passes the volume's when the devices are shared; default the
backup root's `backup.headroom`). `ops` is the barrier layer: every link, unlink, rmdir, mkdir,
create, fsync and the admission `statvfs` go through it by label, which is how the tests crash or fail
each barrier.

Points the text left open, resolved strictly:

- **Abandoned initialization** also covers an **empty** `set-*` directory (the `mkdir` reached the
  disk, `.tmp/` did not). A `.tmp/` holding anything but regular files keeps the set (reported).
- **Opening set files.** Indexes, objects, `SET`, single files and the lock are opened with
  `O_NOFOLLOW | O_NONBLOCK` and must then be regular files (`fstat`): a FIFO or device planted under a
  set name is refused at once instead of blocking the writer under the lock.
- **Doubt** (review H1, M1; re-review N1, N2, N5). Doubts and how each clears:
  - **Durable loss (N1).** Host health keeps per set a **floor** (the start of the KEEP window,
    written durably *before* rotation deletes anything, so a crash mid-rotation leaves old indexes
    below it, never a hole above it) and the seqs found **lost** and **acknowledged**. Every seq
    missing from `[floor, newest]` (newest = the highest seq on disk or in host health's record) or
    recorded lost is a pinned doubt, recorded durably, night after night, until `accept_loss`
    acknowledges it; acknowledgements persist, and both lists drop below the floor when it advances.
    This also detects a lost **oldest** index. Before a floor is recorded (a new set's first
    rotation, or a version-1 record) only gaps between readable indexes are seen, as below, plus host
    health's last committed seq when it is missing, which is recorded as lost too (round 2, C).
  - **The floor never goes down** (round 2, A): new floor = max(old floor, start of the newest KEEP
    readable-or-not indexes at or above the old floor, the known-good index left out). Raising KEEP,
    or keeping an old known-good index, never turns seqs that rotated out legitimately into losses.
  - **Bounds** (round 2, B). The next seq is 1 + max(host health's record, the newest **readable**
    index): names above the record are read from the top until one opens, so a planted or damaged
    name never moves it. "Newest" for the missing range likewise counts readable indexes and host
    health only. A range wider than 4096 seqs (from the floor, or between readable indexes without
    one) is a single pinned doubt, "seq range implausible", that no `accept_loss` clears (host
    health's record or the set must be repaired); nothing is enumerated. `lost` / `acked` are stored as
    at most 64 `[first, last]` ranges (evidence version 3; versions 2 and 1 still read), and the
    evidence file never exceeds the 1 MiB its reader accepts: a write that would is refused (an
    error, hence a doubt or an uncertain commit), a larger file is refused as such.
  - **Operator behaviour.** A lost seq stays a pinned doubt, night after night, until the operator
    runs `--accept-loss <seq>` (on `backup.sh` or `--set-gc`); retention and GC hold meanwhile, so
    space grows by the new objects of each run. The acknowledgement is recorded in host health and
    survives later nights; it drops out once the floor passes it.
  - *pinned*, cleared only by `accept_loss`: the durable losses above; host health's last committed
    index missing or another run under its seq; the last known-good index missing or with another
    run_id; an unreadable index that retention keeps.
  - *other* (an unreadable index outside the kept ones, two indexes with one seq, a gap without a
    floor): also cleared when the seq is below **min(oldest retained index, new seq − KEEP)**, i.e.
    only an index the previous run would already have rotated out. (The review proposed
    `max(…, new seq − KEEP + 1)`; the stricter bound is used, since a larger bound clears more.)
  - **N5:** an unreadable index **inside the KEEP window** (the newest KEEP names) is acknowledged
    only with its exact name in `accept_names` as well as its seq in `accept_loss`, in `write_run` and
    in `set_gc` alike: these are the backups the operator expects to restore from, and a seq alone is
    one mistyped number away from another index.
  - Every cleared doubt is listed in `Report.cleared_doubts` with its reason.
  - **Known-good (N2).** The last known-good index is **always** kept outside the window (one extra
    index), whatever the last pass's outcome or age. Holding it only while the pass failed or was
    overdue let it rotate out after a good pass, and the next overdue night found it "missing": a
    self-feeding doubt. Kept always, its absence is a real loss (pinned). It never lowers the floor
    or the clearing bound.
- **Rotation never unlinks an unreadable index** (a symlink, a non-regular or damaged file), even
  after its doubt cleared: it is reported and left; GC proceeds from the readable retained roots.
  `set_gc` can move it out of the set's namespace (review L3): an unreadable index whose seq the
  operator acknowledged (`accept_loss`, never the newest readable one; inside the KEEP window only with
  its name in `accept_names`, N5) and any unknown `idx-*` name
  listed in `accept_names` is linked to `objects/.bad/<name>.<random hex32>` and unlinked. Such
  entries are kept by GC, accepted by `retire_set`, and are never an index for anyone: **phase 4 (the
  bundle builder, `--verify-set`) reads only `idx-*` names in the set directory, never `.bad`.**
- **Retention memory** (review L4): the kept indexes are chosen from the names before reading; the
  others are read and checked in full, then their directory is dropped. `set_gc`'s move pass keeps
  no directory at all (re-review L4).
- **Durability before the commit** (review M2): before the index link the writer fsyncs every reused
  object file, every shard that holds an entry, `objects/`, the set directory and the root, so an
  object published by a run that died before its shard fsync is durable before an index names it.
- **Lock re-verification** (review L5): after acquisition and before each destructive phase (step 5's
  cleanup and repair, rotation, GC, `set_gc`'s moves, `retire_set`'s deletions) the lock path must
  still name the inode held; otherwise the run stops (`LockLost`): refused before the index link;
  after the commit the result stays **committed** (the index is linked and durable) with retention and
  GC reported `skipped: lock lost`, nothing deleted (re-review N4).
- **Rotation and GC errors.** A failed unlink or fsync while rotating stops rotation and skips GC (the
  deletion may not be durable); a GC error stops GC. Neither changes a committed result.
- **Single files** (review M3) are rotated only when the run has no doubt and rotation succeeded,
  against the number of **readable** indexes left after rotation. A root name counts as a single-file
  archive only if it matches `webterm-<stamp>.(wtbk|tar.gz|tar.gz.enc)`, is a regular file owned by
  the writer's uid and starts with its format's header (`WTBK1` / `WTBK2`, gzip, `openssl enc`'s
  `Salted__`); anything else under such a name is reported, never counted or deleted. Ordered by the
  name's stamp. Residual: a file planted by the same uid with a valid header is counted; the backup
  directory is that uid's (0700), so such a planter could delete the archives directly anyway.
- **`.bad` entries** of objects are kept while their object name is a root (literal reading of GC
  step 3).
- **Reuse check.** An `EIO` while checking a reused object is structural damage (quarantine is a
  link + unlink, so nothing is lost); any other `OSError` refuses the run. A non-regular file at an
  object's name refuses the run (it can be neither reused nor replaced without deleting it). Payload
  damage without a hint passes the shallow check, as designed (the 7-day window).
- **Index link.** `EEXIST` → refused; any other error of the link itself → uncertain (it is at the
  link); the temp's second name is unlinked best-effort after the commit and by the next cleanup.
- **seq exhaustion** (10^12) is refused with "retire the set", not a new set: a second set that opens
  with the same passphrase would make every later run refuse ("two sets").
- **Set count** (review M4): the writer never creates a set when 16 candidates are already present
  (the 17th would never be tried again): refused, "retire one".
- **Admission** counts 3 directories for a new set (+ `SET`), one per new shard and `objects/` when
  missing; the inode check is skipped on a filesystem that reports no inode accounting (`f_files` 0).
  The writes of steps 7–10 run under `backup.write_budget(R)`.
- **Locks.** Exclusive callers create the lock file if it is missing (then fsync the root); the
  shared builder never creates it, and with `unlocked_copy` takes no lock and creates nothing. A
  module guard enforces one acquisition per process. A lock that is not a regular file, or whose
  name no longer points at the locked inode, is refused.
- **`retire_set`** (review M4, L2) opens only the target's `SET` (one KDF; it works with 17 sets or two
  that open). It refuses a target that opens with this passphrase unless `force_opens` (with two such
  sets the operator chooses), and a set host health records as committed in the last 30 days unless
  `force_recent`; with no host-health record for the set nothing shows either way, so both flags are
  required (re-review L2). It scans the
  whole set first (any name outside the layout or non-regular file keeps it, nothing deleted), then
  deletes indexes, objects and `.bad`, `.tmp`, `SET`, the directories, fsyncing each directory.
- **After a refusal** objects already published stay until a successful GC; the next run reuses them
  (shallow check), which is how a first full copy converges.

**Tests** (`tests/backupstore_test.py`): a crash and, at every fsync / link / unlink, an `EIO` at each
of the 97 points of a run on an existing set (cleanup, abandoned init, quarantine, objects, the
pre-commit fsyncs, commit, rotation, GC, single files) and the 84 points of a first run (lock, set
creation, objects, commit): every present index stays complete, none is lost, the outcome is refused
before the link and uncertain / committed after it, and the next run converges (committed, retention
and GC ok, KEEP complete indexes, no unreferenced object, `.tmp/` empty). Plus: lost newest / middle /
oldest / every index (KEEP 1–3), a damaged index header, MAC or directory chunk, a symlinked or FIFO
index, health's run_id ≠ the disk's, `--accept-loss`, cleared doubts reported; an unwritable health
record → uncertain then convergence; an unreadable or missing known-good index; a corrupted reused
object (header, MAC, length, payload with a hint) repaired in the same run; the pre-commit fsyncs
after an earlier shard-fsync `EIO`; inactive and damaged sets never touched; foreign installation
(another set or the current one), two sets, 17 sets (0 KDF), the writer refusing a 17th set, an
unreadable or FIFO `SET` (EACCES; real `chmod 000` as non-root), abandoned and damaged
initializations, unknown names; inode and space exhaustion, the reserve; KEEP 1–3 and the known-good
exception (failed, overdue, never run, structural damage newer, recent pass); lock contention (writer
/ writer, writer / builder, builder / writer, two builders, one acquisition per process, a symlinked
or FIFO lock, a lock replaced during the run), a read-only root without a lock file (builder,
`--unlocked-copy`, writer with `EROFS`; real `chmod 0500` as non-root); `retire_set` (current, recent,
17 sets, two that open, unknown names); `set_gc` (moves of acknowledged indexes); single files
(readable count, planted names, foreign owner); a source raising any exception, bad `deadline_ms`, the
writer's deadline, a set owned by another uid; a missing or symlinked root; memory with 8 × 60 000
entries. Multi-night (re-review): every index lost, then four more nights with the doubt held and no
object deleted, then `--accept-loss` (KEEP 1–3); a lost middle or oldest index held across nights
until acknowledged, the acknowledgement durable; version-1 evidence read; the known-good index kept
over eight nights (recent pass, rotation, overdue, failed) with no doubt; `force_opens` /
`force_recent`; `set_gc`'s move pass holding no directory; a lock lost after the commit; an
unreadable index in the window acknowledged only by name. Round 2: KEEP raised and lowered over six
nights with a known-good index (no doubt, floor never lower); planted unreadable names at seq 200 000
and 9·10^11 (seq unchanged, few doubts, small evidence, three normal nights once removed); host health
at 9·10^11 (one "implausible" doubt); nine lost seqs stored as one range; the evidence size limit; a
version-1 record with every index lost held for four nights.

#### Implementation notes (phase 3, gateway side)

`gateway/app/backup.py` (the core writer, its verification, the object server, the in-process
source) and `gateway/app/ctlsock.py` (the socket ops and the client source). Tests:
`tests/backupset_socket_test.py`; the authenticated fixture for phase 4: `tests/backupset_fixture.py`.

- **Core writer.** `_write_wts_tx(…, layout=SetLayout)` runs the usual snapshot (barrier, VACUUM INTO,
  pins, verify pass, emit pass). In `_emit_recordings`, a generation of an **included** pair whose
  descriptor state in the copy is **sealed** is set aside (`SetLayout.add`, with the verify pass's
  SHA-256) instead of emitted; live and recovered generations, legacy plaintext, the DB, keys and
  the journal stay members. The manifest is `wts-content-3` = `wts-content-2` + `external` (sorted by
  gen: `{gen, phys_len, sha256}`) + `set {set_id, run_id, external_count, external_bytes}`. A set
  core without an erasure journal is refused (content 3 extends content 2). On success the
  snapshot is **not** released: it is returned to the caller (`spool_set_snapshot`). A
  `BackupChanged` rebuild resets the layout.
- **Who accepts `wts-content-3`.** `_parse_content_doc(raw, content3=None)` refuses it unless the
  caller names a route of `CONTENT3_ROUTES` (`"set-core"` now, `"bundle"` for phase 4); every
  existing reader keeps the default. On those routes `external` is checked (types, strictly sorted,
  count / bytes = `set`, Σ < 2^52) and no external gen may also be a member.
- **`verify_spool(f, layout=…, check=…)`.** The core is verified in full under the MK on the
  `set-core` route; the authenticated `set` must name the request's set / run and `external` must
  equal the verify pass's list exactly (gen, phys_len, SHA-256). `check` is the snapshot's
  deadline, run on every read of the spool.
- **Object server** (`backup.ExternalServer`, shared by the socket and the in-process source): only
  gens of the list; offset 0 opens one through `BackupSnapshot._open_gen` (ledger inode check) and
  closes any other; each gen is opened at most once; every later read starts at the previous end;
  a request that would pass `phys_len` is **refused, not shortened** (stricter than `snapshot.read`:
  the client knows the length); total ≤ `external_bytes`; the read that reaches `phys_len` returns
  its bytes only if their SHA-256 equals the verify pass's, else `changed`. Every 64 KiB chunk runs
  the snapshot's `check()` (deadline, cancel).
- **Socket.** `snapshot.start` takes `layout: "set"`, `set_id`, `run_id` (lowercase hex32) all
  together or none (none = today's request and answer, exactly). The set answer adds `installation`,
  `external`, `external_bytes`, `external_digest` (SHA-256 of count u32 LE ‖ entries, = the
  directory's digest) and `deadline_ms` (remaining). `snapshot.objects {snap, after "" | hex32, limit
  1–256}` → `{items: [[gen, sha256, len]…], more}`; `snapshot.object {snap, gen, offset, length 1 B–1
  MiB}` → header + data frame. Any refusal of a set request (a rule broken, `changed`, the deadline,
  an I/O error) drops the spool and its snapshot and closes the connection: the run cannot continue
  and publishes nothing.
- **Holder lifetime.** The ready spool record owns the snapshot (`_Spool.snap`); `_free_holder` (open
  object fd closed, `BackupSnapshot.release`, idempotent) runs from `_drop`, i.e. on
  `snapshot.release`, disconnect, the janitor's expiry, the deadline, any error, and `stop()`; a
  worker that finishes after its connection left releases the snapshot it produced (`_orphaned`).
  While a snapshot is held, the process's backup slot is held too, so another start (set or not)
  answers `backup.busy`; a ready set spool also counts against `MAX_SPOOLS`. The janitor skips a
  spool whose read is in flight in a thread (its fds stay open under the `pread`; the deadline stops
  the read itself).
- **Deadline.** One immutable deadline = step-1 start + `ctlsock.SET_HOLD_SECS` (=
  `BACKUP_HOLD_SECS`, 600 s): the verify pass and `verify_spool` (`snap.check`), every request,
  every frame write (`min(WRITE_SECS, remaining)`) and every object chunk. Past it → `backup.deadline`
  and everything freed. The 60 s idle gap between requests is today's.
- **Client source** (`ctlsock.SetSource`, for `backupstore.write_run`): converts hex and `after = ""`
  to bytes and back, checks every answer's exact shape, and runs every call under the client's
  socket timeout (`io_timeout`; a silent gateway → `ClientError` → the writer refuses). `release()`
  sends `snapshot.release` and closes the connection.
- **In-process source** (`backup.LocalSetSource`, app stopped): the same core spool in a private file
  of the volume's work directory, the same `verify_spool`, the same `ExternalServer`, the same
  deadline (`hold_secs`); `release()` frees the snapshot and the work directory.
- **Not here (phase 5):** the `hostops set-backup` / `set-gc` / `retire-set` / `installation`
  commands and backup.sh's mounts; the writer runs today only from code and tests.

**Tests** (`tests/backupset_socket_test.py`, 52 checks): the set answer's keys, paging (limit 1) and
digest, the core (`wts-content-3`, external = directory, `set` = request, no external gen a member,
the live generation inline), every object byte-identical to its generation file; a request without
`layout` answered with exactly today's keys; protocol errors on the new keys; one open object,
sequential offsets, a gap, past `phys_len`, a gen outside the list, lengths 0 and > 1 MiB, limit 257,
a bad `after`, a gen served twice, another connection's `snap`; slot accounting and release;
disconnect, idle, janitor expiry (and the in-flight read it skips), the deadline passing inside one
long read and before a request, a late worker, `changed`; an erase and a recompaction during the run
(old generations pinned, served whole, retired after release; the next run lists the v2 ones); a
live generation inline, then external once sealed; three nights of `backupstore.write_run` through
the socket (new objects only for the new recording, then full reuse) and `verify_set`; a gateway
silent past the client's socket timeout → refused; who accepts `wts-content-3`; two in-process runs
with no live Store and the in-process deadline; the bundle fixture (content 3 authenticated, its WTS1
the index's `wts-content-3`, objects in directory order, `index_unpacked_len`).

#### Implementation notes (phase 4, restore and whole-set verify)

Code: `backupstore.build_bundle` / `committed_indexes`, `hostops set-bundle`, the bundle route in
`hostops verify` / `stage-restore` (`_open_wtbk2`, `_bundle_of`, `verify_outcome`), and
`backup._materialize` inside `_preflight_wts`. Tests: `tests/backupset_restore_test.py`.

- **Bundle builder** (`hostops set-bundle --root --set --index --out [--unlocked-copy]`, keyless, the
  passphrase from the environment): the shared set lock (or none with `--unlocked-copy`: nothing is
  created on the copy), the set dirfd pinned, the `SET` opened with the passphrase and its set_id
  = the directory's. The index fd is opened once and read **twice** through `pread`: a full pass
  (header MAC, every chunk, final, EOF, prefix = name) gives the WTS1's SHA-256, which the bundle
  writer then requires at the WTS1's boundary while the second pass copies it; each object fd is
  opened once and read once, deep (header = entry, chunks, final, EOF, plaintext SHA-256), straight
  into the writer, which re-checks each part at its boundary. The bundle `bundle-<run>.wtbk` is
  created `O_EXCL`, written metered (space checked first: 88 + P + 16·⌈P / 2^20⌉ above the reserve),
  hashed as written, fsynced, and removed on any failure — only if this call created it: an existing
  bundle of the same run is refused as `bundle-exists` and kept. The second pass must read exactly the
  first pass's directory and `unpacked_len` (else refused). It prints `index <name> run_id <hex>
  sha256 <hex>` (the file's digest) and `bundle: <path>`.
- **Route selection.** `hostops verify` and `stage-restore` open a WTBK2 with contents `(1, 3)`; the
  **authenticated** content byte picks the route. Content 3: `BundleReader` reads the directory
  exactly (refusing `unpacked_len < Σ`), the WTS1 is read through its bounded substream with
  `content3="bundle"` and the budget `max_plaintext = wts_len`, `max_unpacked = expect_unpacked =
  index_unpacked_len` (so tar size + Σ = the header's `unpacked_len` exactly). Every other reader
  (in-app restore, `backup.decrypt`, `verify_restorable`) keeps content 1 only.
- **Materialization** (`backup._materialize`, between the container check and the erasure /
  recording rules): the directory must equal the manifest's `external` list and its set / run the
  manifest's `set`; the copied database's descriptors (decoded with the archive's keyring) map
  every gen to exactly one descriptor; each external gen must be a sealed generation of an
  `included` pair with the same `phys_len`, **and every sealed generation of an included pair must
  be external** (stricter reading of "partition": a sealed generation shipped as a member is
  refused). Each object's plaintext is written `O_EXCL` (a member already at that slot is refused)
  and metered, hashed = the entry; then `BundleReader.finish()` (last part, final chunk, EOF of the
  pinned source) runs before the route returns. `_stage_recordings` then verifies every generation
  in full exactly as for a single file; staging, apply, receipts and the MQTT hold are unchanged.
  Refusals here are `BundleRefused` (structural); a descriptor that does not authenticate stays an
  `ErasureConflict` (policy).
- **Space.** `stage-restore` checks `restore_space_need(header unpacked_len)` (tar + Σ objects)
  before anything is written, as for a single file; `verify` reports the same total.
- **Outcome contract.** Every `hostops verify` and `set-bundle` run prints exactly one `outcome: …`
  line (stdout on success, stderr on a refusal); a refusal that names none — the WTBK2 header, the
  passphrase, the volume's own key, before the route is chosen — is `structural`. A missing line is
  never "ok". `set-bundle` reports a held set lock as `skipped-lock` and too little space as
  `skipped-space` (`backupstore.Refused.code`), never `structural`.
- **Outcomes** (`hostops.verify_outcome`): `structural` (any passphrase-layer, structure or materialization refusal),
  `needs-original-key` (`SnapshotWrongKey`: the WTS1 / its keys.wtk under another MK id, e.g. after a
  rotation), `refused-policy` (erasure, journal or key-policy refusals), `ok-quarantine` (accepted;
  the erasure decision is `unproven`), `ok`. The loop over the committed indexes, the report in host
  health, `skipped: space / lock` and the timer are phase 5 (`backupstore.committed_indexes` lists
  the indexes newest first for it).
- **Not here (phase 5):** restore.sh / backup.sh wiring (`--verify-set`, the private directories,
  `restore.sh <set>/idx-….wtbi`), `hostops capabilities`.

**Tests** (`tests/backupset_restore_test.py`, 38 checks): the refusals of the plan, each through both
`verify --for-restore` and `stage-restore` with the target's tree unchanged and nothing staged —
`wts_len` ± 1, hidden trailing bytes, a valid prefix followed by another bundle, directory ≠ manifest,
a duplicate gen, a missing object, a truncated bundle, a flipped object byte, swapped objects, an
object of another set / run, an index (content 2) on the bundle route, `unpacked_len < Σ`; the builder
refusing a symlinked, misnamed or truncated object (no bundle left); a bundle restored and applied
gives the same `.wtx` generations and the same database (inode columns aside) as a single file of the
same night; the receipt's normal branch, the `committed` replay branch, and a receipt lost before its
fsync; the MQTT hold derived from the receipt after apply; a wrong-key boot leaves the staged restore
and the volume untouched; an erasure on the same volume after the set was written → tombstoned at the
next boot (RK destroyed, unreadable); a fresh host → `ok-quarantine`, then quarantined at apply; an
erase between stage and apply → the recheck wins; outcomes `ok`, `structural`, `needs-original-key`
after a key rotation, the `refused-policy` mapping; `set-bundle`'s printed digest = the file's; a wrong
passphrase → structural; a copied set without a lock file only with `--unlocked-copy`; the in-app
restore refusing a bundle at the header. After the phase-4 review: each refusal case is named after
the check it reaches and asserts that refusal (the `wts_len` ± 1 cases keep the plain_len formula so they
reach the WTS1 substream; a duplicate gen is refused while the directory is read and never reaches
materialization), multi-chunk variants on a 3-chunk bundle (`wts_len` ± 1, bytes after the final
chunk, a second bundle appended, truncation in a middle and in the last chunk), a sealed generation
shipped as a member, a content-1 WTBK2 wrapping a `wts-content-3` core, the outcome contract
(passphrase and volume-key refusals, `skipped-lock`, `skipped-space`), `bundle-exists`, and the second
pass reading another directory. **Not reachable end to end:** two authentic descriptors naming one
generation (descriptors are authenticated under the KWK and the writer never produces them); that
guard in `_materialize` is a belt. Not covered here: a remote authentic erasure fork (it needs
destination fixtures; the decision code is the single file's, covered by `erasure_test`).

#### Implementation notes (phase 5, host scripts)

- **Default.** The Compatibility section names `set` as the default for protected volumes once the
  capability is present, no off-host destination is set and the live mount is possible; plan item 5
  makes that default part of the release acceptance ("both reviews' lists, then the set default").
  Phase 5 therefore ships `WEBTERM_BACKUP_LAYOUT=single` as the default; switching it is one line in
  `backup.sh` (`layout_choice`) once the reviews are closed.
- **Host commands** (`hostops`): `capabilities` (`set: 1`, `outcome-contract: 1`; an image without it
  predates sets → single file / restore refused), `installation` (read-only), `set-backup`
  (`--live` = control socket only; otherwise in process under the boot lock), `set-gc`, `retire-set`,
  `set-list` (newest first, shared lock), `set-verify-record`. Reports print one JSON line plus plain
  `result:` / `retention:` / `readable-indexes:` lines for the shell.
- **State** (N3, H2, M3): `WEBTERM_BACKUP_STATE_DIR` is root's (0700): `last-ok` (when the last
  whole-set pass passed; the due check reads only this) and `no-progress`. Its child `set/` is the
  gateway uid's: `evidence.json` (Evidence v3) and `verify.json` (the last pass: ok, known-good =
  newest `ok`, `structural_newer`, `last_ok` kept across failed passes). It is refused when it is a
  symlink, or its real path is the backup directory, inside it or around it.
- **Single archives** (M2): backup.sh rotates its own single files only when the writer reports
  `verify-ok: 1` (the last pass passed, nothing structural newer) and `known-good-kept: 1` (that
  pass's known-good index is still on disk), retention ran, and tonight's due pass did not fail.
- **Live writer**: `docker run --init --name webterm-bk-<volume>-<pid>-<n> --network none --user
  <gateway uid>` on the app image with the set root, `state/set` and `<volume mountpoint>/.ctl:
  /data/.ctl:ro` — never the volume, never the key. The writer checks that `/data/.ctl` is a real
  directory of its own uid and that the socket's server (SO_PEERCRED) runs as its own uid (L3, defence
  in depth: the mount is by path). A live run that is refused does not fall back to a single file;
  only the three up-front conditions do. Helpers are removed by the script's EXIT/INT/TERM trap; at
  start, under the lifecycle lock, helpers left for this volume by a killed run are removed (L2).
- **Whole-set pass**: `--verify-set` (own daily timer `webterm-backup-verify`, installed by
  `host-health.sh --install`, so also by upgrade.sh; `--if-due` exits 0 before any container, lock or
  record unless the layout is `set`, a set exists and the last pass is older than
  `WEBTERM_BACKUP_DEEP_DAYS`; skipped, not failed, while the lifecycle lock is held). Also run first by
  the nightly backup when due. Per index: keyless `set-bundle` into a gateway-uid `w/` inside a
  root-only `.verify-*` directory, the bundle renamed out and checked, then `hostops verify --sha256`
  (live or read-only), the `outcome:` line recorded. The pass writes its own host-health record
  `backup-verify` (System health *Backup set restore test*: error → critical, warn → warning, older
  than 8 days → overdue); it never writes `backup`. A due pass that did not pass also turns the
  nightly `backup` record to `warn`.
- **restore.sh**: a `.wtbi` inside a directory with `SET` takes the set route: capability check
  first, then the keyless builder with the set root read-only into `PRIV/w`; the bundle is renamed
  into the root-only `PRIV` and checked (regular, one link, the gateway uid's), its digest must equal
  the builder's report; then the existing verify / stage flow (M1).
- **Verification of phase 5** (2026-12-04): `hostops capabilities` also prints `passphrase-file: 1`;
  both scripts ask once per run and refuse an image without it (≤ 3.9.2, e.g. after `rollback.sh`)
  wherever a `docker run` would need the passphrase (backup.sh with the app stopped; restore.sh
  always, before anything is stopped), naming the remedy (`*.sh.bak` from upgrade.sh, or upgrade the
  image), never falling back to `-e` (M-1). Helpers carry `webterm.bk.volume=<volume>` and
  `webterm.bk.pid=<pid>` labels, and sweeps filter on them exactly (L-a). With a daemon API ≥ 1.45
  `.ctl` is mounted as `type=volume,volume-subpath=.ctl` (the daemon resolves it inside the volume),
  else the read-only bind remains, guarded by the writer's L3 checks (L-b). The backup and state
  directories need every existing ancestor root's and not group/other-writable unless sticky (L-c).
  The passphrase file lives in `/run/webterm-backup/p.<pid>.*` (root, 0700, tmpfs; stale entries of
  dead PIDs swept at start) (L-d). System health ignores `backup-verify` unless the last `backup`
  record says layout `set`; an unhealthy app during the timer is a `warn` skip (L-e).
- **Audit of v3.9.3** (2026-12-05, `.audit/2026-12-05-last10days-codex.md`). H1: in set mode (and
  for every set command, including the timer once the layout is `set`) `WEBTERM_BACKUP_DIR` and
  `WEBTERM_BACKUP_STATE_DIR` are checked before root's first filesystem operation on them — the
  `mkdir` / `chmod 700` of the backup directory, the docker bind mounts, and the timer's read of
  `last-ok`; before, `mkdir -p` / `chmod` ran first and the L-c refusal came after the tree had been
  touched. `trusted_dir` walks the path one component at a time with `lstat`: absolute, no `.` / `..`,
  no symlink anywhere (stricter than L-c's "real path": the configured spelling is what root uses
  later, so a link in it is a name someone else may control), each ancestor root's and not
  group/other-writable unless sticky, the directory itself root's and private; missing components are
  created `0700` one at a time and re-checked. The early no-op of the timer without layout `set` stays
  first. M1: set directories on disk with no set that opens (`set-list` → `set: none`: changed
  passphrase, damaged header) are a failed pass, `backup-verify` error, exit 1, the nightly `backup`
  record `warn`; `last-ok` and `verify.json`'s `last_ok` are untouched; an empty set root stays a
  quiet "nothing to test". Its review (L-a): `set-list` adds `none: empty | abandoned | unopenable`
  and a `none-detail:` line; only abandoned initializations stay a quiet "nothing to test" (the
  writer removes them next run, and its failure is on the `backup` record); `unopenable` (a set
  that is not abandoned, a damaged one, or a non-directory `set-*`), or an image without the line,
  is the error, which lists the possible causes rather than naming the passphrase. Handoff 1 (reproduced): set discovery used `compgen -G "$OUT/sets/set-*"`,
  a glob over the configured path — under a literal `backup[1]` no set was found (the timer and the
  pass were silently inert), and an empty `empty[1]` matched a sibling `empty1`; it is now `find` on
  the literal directory, and the index list is no longer subject to pathname expansion. L1
  (`ctlsock`): `stop()` with a read in flight unlinks the spool's name while the spool directory fd
  is still open; the deferred drop closes the fd and releases the snapshot but does not unlink again
  (after a restart the name would resolve in the new spool); a second `stop()` does not unlink
  it again (review L-d). Review L-b: a snapshot worker gets its own `dup()` of the spool directory
  fd, so a worker cancelled by `stop()` still unlinks its partial spool; whoever takes the spool over
  (`_orphaned`, the failure branch, or registration) closes that copy. Review L-c: with layout `set`
  configured, the path rules apply also on a night that falls back to one archive.
- **Exit codes**: backup.sh exits 0 (committed; warnings in host health), 1 (refused), 2 (usage),
  4 (the set run's outcome is uncertain: the next run re-inspects the set).
- **Found by the real-container run** (`scripts/e2e-backupset.sh`, in `ci-local.sh backup`): the
  floor window excluded a known-good index that was *inside* it (the whole-set pass makes the newest
  index known-good), so the floor named an index the same rotation deleted and the next night held
  retention on a pinned doubt. The window now includes it (commit "the floor's window includes a
  known-good index inside it", test `a_floor_kg_in_window`). Also observed: killing `backup.sh` does
  not stop its `docker run` helper; until that container exits it holds the set lock, and a new run
  is refused with `skipped-lock` (fail closed, as intended).

#### Review dispositions

First review (2026-11-29) and re-review of `6bd07dd`, `.audit/2026-11-29-backup-sets-design-codex.md`.

| Finding | Decision | Where |
|---|---|---|
| H1 GC roots | Self-describing index (no sidecar), no-replace publication, delete = one unlink + fsync, GC only from roots read in the sweep, foreign installation refused | Model, Formats, Writer, Retention |
| H2 live key boundary | Keyless helper on a `.ctl`-only mount; gateway verifies under MK / RK; helper verifies its finished files; four socket ops | Trust, Writer |
| H3 one restore path | Bundle (pin) → explicit bundle route → existing acceptance, staging, apply | Restore |
| H4 INV-14 | Archive journal and existing plan decide; set never evidence | Restore "Erasure" |
| M1 pins | 600 s budget unchanged, one fd, sequential reads | Writer |
| M2 recompaction | Two generations until the last old index retires; in the budget | Recompaction, Space |
| M3 whole set | Every committed index through the restore acceptance | Whole-set verification |
| M4 budget | Admission before the first allocation, phase table, metered writes | Writer 6, Space |
| M5 locks | One order, never-replaced lock file | Locks |
| M6 receipts | Standard staging ⇒ receipt and MQTT hold unchanged; content allow-list | Restore, Formats |
| M7 vectors, leakage | Byte-exact formats, vectors, leakage table | Formats, Metadata, appendix v3 |
| M8 retention | Bound in successful GCs, extenders listed, bytes by category | Retention |
| L1 scope | Local only, single fallback, export deferred | Scope |
| L2 text, health | 3.9.x, seq not clock, UTC, separate outcomes | Host health |
| **B-H1** lost commit metadata | No sidecar to lose: the index carries `seq` / `run_id` / directory under the passphrase; host health keeps the last committed `(seq, run_id)` as independent evidence; a missing newest index, a seq gap or an unreadable index is **doubt** (no deletion, no GC) until it ages below the retained range or the operator acknowledges; fsync failure after the link = **uncertain**; inactive / damaged sets never deleted automatically (`--retire-set`) | Model, Trust, Layout, Writer "Order", Retention |
| **B-H2** verify blocked by damage | `--verify-set` is its own read-only command and timer, runs before the nightly writer; the writer's step 5 repairs structural damage in reused objects (re-verified, quarantine ordered) so it cannot block the commit; the last known-good index is kept while the pass fails or is overdue; capture and restore-test outcomes separate; the 7-day window documented | Whole-set verification, Writer 5, Retention 2, Host health |
| **B-M1** bundle boundary | Dispatch on the authenticated content byte; exact prefix, caps and plain_len before the WTS1; bounded `wts_len` substream with its own EOF; `wts-content-3` only in the route; sizes proved; WTBK2 `finish()` + pinned digest before return; builder reads through the checked fds; fixtures named | Formats, Restore, plan 4 |
| **B-M2** lock scope, `--set-gc` | Root mounted, existing lock opened by root dirfd, one acquisition per process; verify = shared, repair = writer only; `--set-gc` = no-spool flow with the installation from `hostops installation`, no rotation; copied read-only sets need `--unlocked-copy`; verifier prints exactly which index it bundled | Locks, Retention, Whole-set verification |
| **B-M3** holder lifetime, progress | `BackupSnapshot` owned by the ready spool and freed once on every teardown; one immutable deadline over every phase and frame; `changed` aborts; conditional convergence with a non-progress alarm, no budget extension | Writer |
| **B-M4** admission gaps | Only reads / unlinks before admission; `mkdir`-based directory creation with parent fsyncs and abandoned-init rule; inodes; shared-device phases checked together; serial weekly peak; repair inside W; inode test | Layout, Writer 1, 5–7, Space |
| **B-M5** cohorts, downgrade | Automatic deletion only of verified current-set indexes and of single files; inactive / damaged sets by operator only; historical-set recovery needs a set-capable image | Retention 4–5, Compatibility |
| **B-M6** repair vs policy | Distinct outcomes (`structural`, `needs-original-key`, `refused-policy`, `ok-quarantine`); only structural damage is quarantined, after re-verification; replacement verified before publication; no erasure destination, no change to current artifact retention | Whole-set verification, Writer 5, Restore "Erasure" |
| **B-L1** codec bounds | WTBK2's own parameter check, shared caps, seq exhaustion, KDF counts and candidate cap; fixture-only salts labelled; authenticated bundle fixture from phase 3; contiguous hex; decision 4 recorded | Formats, appendix v3, plan, Decisions |
| **B-L2** one transaction model | One lock implementation, one read-only verifier, one repair / GC operation, standard staging | Scope |
| Release acceptance (both) | Phase 5 and its review gate | Implementation plan |

#### Decisions for Stefan (confirmed by Stefan, 2026-11-29: all four as written)

1. A backup directory holding another installation's set is **refused** in set mode (rather than
   partitioned per installation).
2. With any off-host destination configured, the run is **single-file** (no set), and single-file
   export of an index is deferred (downgrade = one `LAYOUT=single` backup first).
3. The weekly whole-set pass verifies every retained index through the full restore acceptance,
   so it costs KEEP × (read + scratch of one full backup) per week.
4. The live set path needs a `.ctl`-only mount (`volume-subpath`, or a read-only bind of the volume's
   mountpoint + `/.ctl`); without it the run falls back to the single-file `docker exec` route.

#### Owner answers (Stefan, 2026-11-29)

1. The `set` layout is the default for protected volumes; the single-file archive stays available.
2. Deep verify of the whole set every 7 days (not every night).
3. FTPS off-host keeps the single-file fallback; no `DELE`-based set mirror.
4. The gateway-side hash cache is deferred to a later release.
5. Production's `backup.sh` has no off-host destination today, so the first version may be
   local-only; the in-app SFTP backup remains the off-host copy.

The questions as asked: (1) default layout `set` or opt-in; (2) deep-verify cadence, 7 days or
nightly; (3) FTPS: single-file fallback or a `DELE`-based mirror; (4) a later gateway hash cache (an
additive `tx_files` column); (5) which off-host destinations production's backup.sh uses.

### 12.11 Recordings: publication, readers, backup coherence, erasure (PR5 design)

Normative design, **no code yet**. Closes, for review, the descriptor part of §12.8 contract 1 and
contracts 2, 3 and 5. Where §4, §5, §6 or §12.1–§12.5 are vaguer or differ, this section wins; in
particular (a) an index is rebuilt only by a **verified parse**, never by a length scan (§12.1
"Index"), and (b) generation files never move to `arhiva/` (§4.4 "Archive moves sealed
segments"). It applies only to a protected volume (`keys.wtk` present, §12.10 "Which path"); a
legacy volume keeps the 3.7 recording code unchanged. Writers stay disabled until this section has
passed review and the tests of §12.11.7 pass. Revised after the independent review of 2026-11-24
(findings H1–H5, M1–M6, L1 → §12.11.9); the §12.8 pointers to contracts 1, 2, 3 and 5 stay "in
review" until a second review closes §12.11.9. PR5 may land `txstore` and its fixtures before
then, with writers and migration **not** enabled.

**PR5/PR6 boundary (recheck ee2068b, R-H1).** PR5 ships the writer, the readers and the backup
path of this section with **recording encryption disabled by default**; PR6 ships the migration
(§12.11.5), the erasure journal (§12.11.4) and the continuity quarantine. Normative for a PR5
build:

- *The flag.* Recording encryption is switched on only by `WEBTERM_TX_RECORDINGS=1`. Absent, empty
  or any other value → off. In PR5 nothing but the test gates set it. Since PR6 (migration,
  erasure journal, quarantine: the readiness checks below report ready) it is an **operator
  opt-in**: both compose files pass `WEBTERM_TX_RECORDINGS: ${WEBTERM_TX_RECORDINGS:-}` through
  (empty = off), `.env.prod.example` shows it commented out, and docs/INSTALL.md *Encrypting session
  recordings* lists the pre-checks (protected volume, an attested SFTP/FTPS destination, a fresh
  backup, free disk). No installer, default or upgrade sets it.
- *Off (the default), on any volume, legacy or protected.* Recordings are written, read, shared,
  searched, capped and backed up **exactly as in 3.7**: plaintext `.out`/`.cast`, the 3.7 recorder,
  the 3.7 readers, the v1 backup members. No `tx_descriptors`/`tx_files`/`session_keys` row is
  created for a recording. A volume on which such rows or generation files exist (left by a test
  or by a later build) is not served by the plaintext path: boot refuses with an Owner-facing
  message (`recordings encrypted by a newer build`), never reads them as absent.
- *On.* Boot evaluates, after keyring and schema and before reconcile: `migration.ready()`,
  `erasure_journal.ready()` and `quarantine.ready()` (each a PR6 component reporting that its tables,
  its journal head and its recovery pass are in place). In a PR5 build these do not exist and
  report **not ready**, so boot **refuses** the flag on a protected volume (exit with a clear
  message, System health not reached; the operator removes the flag). The only exception is a
  volume created by the test fixture helper, which writes `tx_state.test_volume = 1` at creation;
  nothing else sets it, a restore refuses an archive whose DB carries it, and a gateway that finds
  it outside a test gate (`WEBTERM_TEST_GATE` unset) refuses to boot. Enabling on a real volume
  therefore requires PR6; with PR6 the three checks report ready and the flag opens a protected
  volume (it is still refused on a legacy one).
- *Restore and backup in PR5.* No backup or restore report claims erasure continuity before the
  journal exists: a PR5 manifest records `erasure: not-tracked` and lists recordings as plaintext
  v1 members; restore reports "erasure history: not tracked by this version" and applies no
  journal reconciliation. An archive carrying WTX1 generations or a WTJ1 journal member is refused
  by a PR5 build outside a test volume (it cannot honour the access and erasure contract they
  imply), never restored without them.
- *Absent vs lost journal.* PR6 distinguishes a dataset that never had a journal (`erasure:
  not-tracked` in its manifest, or a pre-3.8 archive) from one that had it and lost it (manifest
  says `tracked`, member missing or unauthentic → quarantine, §12.11.4). PR5 writes only the
  first form.

#### 12.11.0 Layout and tables

- **Files:** `transcripts/<sid>.<k>.<gen>.wtx` (`k` = `out` | `cast`, `gen` = the gen_id as 32
  lowercase hex) and the optional cache `transcripts/<sid>.<k>.<gen>.idx`; both names are in the
  reserved namespace (`keys.is_reserved_name`, imported, not restated). All WTX1 files stay at the
  top level of `transcripts/`; archiving is a database state. A generation file is created with
  `openat(transcripts_fd, name, O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC, 0600)` and, once
  published, is **never renamed, truncated or rewritten**; the only removal is `retire(gen_id)`
  (deferred while pinned, §12.11.3). Readers open it with `O_RDONLY|O_NOFOLLOW` and check on the fd:
  regular file, `st_nlink == 1`, size ≥ the descriptor's `phys_len`.
- **Tables** (new, `CREATE TABLE IF NOT EXISTS` in `db.SCHEMA`; no foreign key to `sessions`: a
  recording outlives its session row, `delete_session` only archives it):

| Table | Columns | Role |
|---|---|---|
| `session_keys` | `sid` PK, `envelope` (type 6 RK envelope under KWK, §12.2), `created`, `origin` (`session` \| `migrated` \| `orphan`) | The RK. Deleting the row is destroying the key. |
| `tx_descriptors` | (`sid`, `kind`) PK, `blob` (WTD1, §12.3), `version`, `committed_at`, `archived_at`, `status` (`ok` \| `quarantined` \| `recovery` \| `damaged` \| `absent`) | The authenticated generation list, plus housekeeping columns. |
| `tx_files` | `gen_id` PK, `sid`, `kind`, `state` (`reserved` \| `created` \| `collision` \| `published` \| `retired` \| `gone`), `dev`, `ino` (set at `created`), `created` | Ledger of every generation name ever reserved. Only a `created` row (an `O_EXCL` create that **this** operation performed, inode recorded) gives a right to unlink, and only that inode. |
| `tx_migration` | (`sid`, `kind`) PK, `dir` (`transcripts` \| `arhiva`), `name`, `dev`, `ino`, `size`, `mtime_ns`, `sha256`, `state` (`pending` \| `converted` \| `unlinked` \| `missing` \| `failed` \| `orphan`), `error` | Durable inventory of plaintext recordings, taken once (§12.11.5). |
| `tx_state` | `key` PK, `value` | `erasure_head` (n, mac), `attested_heads` (per destination: n, time, object name), `keyring_epoch` (epoch, mac), `recordings_format`, `revocation_epoch` (global, §12.11.2). |

- **WTD1 flags.** The descriptor's `reserved u16` becomes `flags u16` (bit 0 = `converted`: the
  recording was migrated from plaintext; any other bit set → decode refused). Covered by the
  descriptor MAC, so a converted session is known as converted from authenticated data. No WTD1
  descriptor exists outside tests yet (writers are disabled), so `ver` stays 1; `txdesc.py` and its
  vectors change in PR5. The decoder keeps the wire cap of 4096 generations; the **operational**
  cap is 256: a larger descriptor (restore of an older build, interrupted merge) is accepted and
  merged down by the next janitor pass, never refused at restore for its size alone.
- **Keyring epoch binding (M1).** WTD1 carries no epoch. Each `keys.wtk` publication writes, in the
  same barrier, `tx_state.keyring_epoch = (epoch, HMAC(K_desc, "wt/v1/kepoch" ‖ installation id ‖
  epoch))`. Every boot compares it with `keys.wtk`: DB epoch lower than the file's (DB rolled back
  alone) or a bad MAC → every recording quarantined (§12.11.4), System health critical. A DB epoch
  higher than the file's is the restore case the §12.10 stage already handles. Nothing else is
  promised about rollback (§12.11.1 "Rollback limit").
- **Ledger compaction.** A `retired` row becomes `gone` once its unlink is confirmed (directory
  fsynced); `gone` and `collision` rows older than 90 days are deleted. After that, gen_id
  uniqueness rests on the 128-bit CSPRNG alone, as it already does after a restore (§12.11.1).

- `version` must equal the version inside `blob` (mismatch = `damaged`). The unauthenticated columns
  (`committed_at`, `archived_at`, `status`, the ledger) are hints for UI, retention and recovery:
  none of them can make a reader serve a byte the authentic descriptor does not cover, and **no
  recovery step deletes a file that an authentic descriptor lists**, whatever the ledger says
  (integrity alarm instead). Their tampering needs a write to the database, which is outside the
  phase-1 promise (§8).

#### 12.11.1 Writer lifecycle and publication (contract 1)

**Locks.** `txstore.lease(sid)`: one in-process `asyncio.Lock` per sid (§5). `txstore.barrier`:
one process-wide `asyncio.Lock` (§12.4). Lock order is always lease → barrier; inside the barrier
only the DB transaction (or the backup snapshot of §12.11.3, or the erasure journal append of
§12.11.4, the one fsync allowed there) runs; record fsync and file I/O happen **before** the
barrier is taken; no network I/O, off-host upload or unbounded `await` runs under either lock.
Cross-process exclusivity is the boot lock (§12.2); §12.11.3 says how the host-side backup meets it.

**Per-session coordinator (H1).** Each recorded sid has exactly one `txstore.Recorder`: a single
worker task with a FIFO job queue. It alone owns the writers and their fds (closed only by the
worker, after its last job), and it is the only code that runs **checkpoint, seal, roll, cap/merge
publication, finalize, writer change (start, re-adoption after teardown, agent epoch change) and
the migration of a live session**. A job holds the sid's lease from start to end, end to end:
capture → append → fsync → DB commit → `hub.committed` update. Two jobs of one sid therefore never
overlap, so a later checkpoint cannot be captured before an earlier one commits. The loop side
never touches a writer: `_process_output` only appends to the kind's *pending buffer*; a job starts
by **swapping** that buffer for an empty one (synchronous, one tick), so output arriving while the
job runs goes to the new buffer and never into the batch in flight. Callers await a job's future
through `asyncio.shield`: cancelling a caller (request, teardown) never cancels a job that has
begun; teardown enqueues `finalize` behind it. Other modules (reconcile, `delete_session`, archive,
purge, migration of closed sessions, erasure) take the same lease, so they serialise with the
coordinator; on a protected volume `sessions.agent_epoch/agent_offset` is written **only** by a
coordinator job (a source-scan test lists the writers of those columns).

**Isolated transaction.** `db.execute` commits on its own, so publication never uses the shared
helpers: `txstore` opens its own connection, used only under the barrier, and runs `BEGIN
IMMEDIATE` … `COMMIT` with no other statement interleaved and no `await` other than the DB thread
hop. Inside the transaction, before writing, it checks (CAS + monotonicity, refused → `ROLLBACK`):

- each descriptor row's `version` equals the version the job started from, and the job's writer
  token equals the hub's current one (a job of a replaced writer is dropped, its fds closed);
- **checkpoint / seal / roll:** the new generation list *extends* the committed one: same gen_ids in
  the same order, every count (`data_count`, `plain_len`, `phys_len`) ≥ the committed one, a
  committed `sealed`/`recovered` never changes, at most one new `live` at the end;
- **cap / merge:** a typed operation: the committed list starts with exactly the pinned P (gen_ids
  and counts), the tail L is preserved unchanged, `list_epoch` bump only for a cap;
- the agent position: same `agent_epoch` and `agent_offset` ≥ the committed one; an epoch change
  only in a writer-change job, which also opens a new generation.

**A checkpoint that loses** (CAS or monotonic check fails — impossible with the queue, so treated as
a bug: audited, System health warning) publishes nothing; its records stay in the file past
`phys_len` (never read) and the next job of the **same** writer re-captures a superset. It is never
retried with its old capture. **Uncertain outcome** (an exception at or after `COMMIT`): the job
does not assume a rollback; it re-reads the rows on a fresh connection: version = target and blob
hash = the job's → committed (update `hub.committed`); version = start → not committed (retry the
same capture once, then break the writer as below); anything else → the sid is re-adopted through
crash recovery (§12.11.1 table) before any further job.

**RK.** At the first writer start of a session on a protected volume (SessionHub creation, before
any output is accepted): if `session_keys` has no row, RK = `secrets.token_bytes(32)`, wrapped under
KWK, `INSERT` committed under lease → barrier before any generation is reserved. Both kinds use the
same RK (their descriptors carry the same RK hash). The unwrapped RK lives in the hub and in the
bounded txstore key cache (≤ 256, `repr` hidden), dropped on erasure. An envelope that does not
unwrap, or a descriptor whose RK hash differs → the hub does **not** start (attach refused with
`transcript.keyError`, System health alarm): a protected session is never run unrecorded because
of a key fault.

**Generation start (reservation, private).** `gen_id = os.urandom(16)`; under lease → barrier
`INSERT tx_files(gen_id, sid, kind, 'reserved')` committed (a UNIQUE violation → new id); then the
`O_EXCL` create. EEXIST → the row becomes `collision` (the existing file is **not ours**: never
unlinked by us, reported as an orphan if it is in the reserved namespace), new id. Success →
`fstat`, row → `created` with (`dev`, `ino`) committed **before** `txformat.Writer` writes the
header.
Nothing of this is in a descriptor: readers cannot see it. A generation is opened at writer start
and right after each roll, so the synchronous flush always has a writer; one that is never
published (no data before close) is retired at close, never published empty.

**Uniqueness proof (§12.8 PR1 note).** `Writer` has no reopen: each one is built on a fresh fd
from an `O_EXCL` create, under a gen_id drawn at random and reserved UNIQUE; its keys derive from
(RK, kind, gen_id); a broken writer's gen_id is never reused (its row stays until retired). So
every (K_rec, nonce) is new across all attempts, crashes included. A restore brings back an older
ledger but no older gen_id is reused except by a 128-bit RNG collision; a VM clone with RAM stays
the stated limit (§12.1).

**Hot path and checkpoint** (same triggers as today: 64 KiB unpersisted or 2 s, idle flush after
2.5 s, forced on resume/unlock, after a gap marker and at close):

1. `_process_output` (loop, synchronous): append the plaintext to the kind's pending buffer,
   `agent_offset += len`, OSC 133 scanner on `out_pos` (logical offset). No file I/O on the loop.
2. Checkpoint job (coordinator, lease held): swap the pending buffers and, **in the same tick**,
   take `(agent_epoch, agent_offset)` of their end. Off the loop (worker thread): cut each batch into
   DATA records of ≤ 64 KiB and `Writer.append` them; before each record and before SEAL the job
   reserves room against the §12.1 **hard** limits (records, bytes, SEAL size): a batch that would
   cross them is split, the generation sealed and a new one opened inside the same job, so a burst
   that jumps over the 90 % roll mark never overruns a limit. Then capture `S = {per kind: gen_id,
   data_count, plain_len, phys_len} + (agent_epoch, agent_offset)`.
3. Still off the loop: `fsync` every writer fd written since the last commit (**both** kinds;
   today only `.out`), and the `transcripts/` directory when S contains a generation not yet
   published.
4. Lease (still held) → barrier → **one isolated transaction** with the checks above: both
   descriptors re-encoded with `version + 1` and the live entry's counts from S;
   `tx_files.state = 'published'` for a newly listed generation; `committed_at = now` when the
   `.out` plain_len grew; `sessions.agent_epoch, agent_offset` from S (never the current values).
   Commit → `hub.committed = S`. Exclusive watermark = `data_count`.

**Backpressure (M4; recheck ee2068b, R-H2).** Bounds: the pending buffers are capped at 8 MiB per
sid **and** 64 MiB for the whole process (`REC_BUFFER_TOTAL`); a job's in-flight batch counts
against both until the job resolves. While a job (or a barrier held by a backup's `VACUUM INTO`)
delays the next checkpoint, output keeps going to browsers and into the pending buffer. When a cap
would be crossed, that sid enters **overflow**: the recorder discards its *pending* buffer (never
the batch in flight), stops buffering and counts the dropped bytes. It does **not** rewind
`agent_offset` (memory or DB) while a job is in flight. When the in-flight job has resolved
(committed, not committed, or the worker lost — "Supervision" below), the recorder re-reads the
committed position C (descriptor counts + `sessions.agent_epoch/agent_offset`, one read
transaction) and resumes from C: on an agent host the stream is re-attached at C's agent offset and
the bytes from there come back from the ring (to the recorder only, never again to browsers); the
bytes the ring no longer has — and on SSH, telnet and serial, every dropped byte — become **one**
`GAP_MARKER` at `.out` logical position C carrying the dropped length (the same pair as a `.cast`
gap event). The recording is `degraded` (§12.11.8 Q5) from the first dropped byte until that marker
is committed: System health alarm and an audit entry with position and size. A single record
append is bounded (≤ 64 KiB, one `os.write`) and never runs on the loop.
5. Readers trust exactly `hub.committed` / the descriptor. Because step 2 captures the offset and
   the counts together, the committed agent offset is always the end of the committed prefix: a
   restart replays from there into a new generation, so the 3.7 duplicate after a crash (bytes in
   the file past the committed offset) disappears.

**Failures.** A DB error advances nothing; the next checkpoint publishes a superset. An fsync error
or an ambiguous write breaks the writer (§12.1): the generation is abandoned without SEAL (the next
publication marks it `recovered` at its last committed counts), a new generation is opened, and
the hub rewinds `agent_offset` to the committed value and re-attaches the agent stream from it (the
existing replay path: bytes the agent ring no longer has → `GAP_MARKER`, as today); replayed bytes
up to the pre-failure offset go to the recorder only, never again to browsers. Repeated failure
(ENOSPC) → recorder `degraded`: terminal I/O continues, retry every `CAP_RETRY_SECS`, `GAP_MARKER`
at resumption, System health alarm. *(Availability choice, see §12.11.8 Q5.)* The gap marker sits at
the `.out` logical offset where recording resumed (the committed end); the same position goes to
`.cast` as a gap event. Web replay and the recorder see the same marker. An agent epoch change
while degraded (agent restarted) → nothing is replayed from the old ring, the marker is written,
the writer-change job opens a new generation. SSH, telnet and serial sources have no agent ring:
bytes lost while degraded are gone, the marker records that. A key fault is different: it
**refuses** the hub (above); only write faults degrade.

**Supervision, worker loss and restart (recheck ee2068b, R-H2).** A batch is `queued` (in the
pending buffer), `in-flight` (swapped into a job) or `durable` (its commit observed and
`hub.committed` updated). The **only** source of the resume point is the committed state: the two
descriptors and `sessions.agent_epoch/agent_offset`, written in the same transaction (hot path
step 4). Memory is a cache of it and is never trusted after a fault.

- *Supervisor.* One process-wide supervisor awaits every Recorder worker task. Each job's future
  is resolved in the worker's `finally` (its result, or `RecorderLost`), so no caller waits on a
  future without an owner. A job's fds and its lease are released only after its blocking I/O call
  has really returned: a thread still inside `write`/`fsync` keeps them, and the worker joins it
  before closing anything.
- *Worker dies or is cancelled mid-job* (an exception outside the job's own handling, or the
  shutdown cancel after the 5 s budget): the supervisor marks the Recorder `lost`, refuses new jobs
  for the sid, waits for any thread still in I/O, closes the fds, then re-adopts the sid exactly as
  boot crash recovery does for one sid (table below): descriptors, ledger and agent position
  re-read on a fresh connection in one read transaction; the live generation becomes `recovered` at
  its committed counts; a new generation is opened by a writer-change job; the stream is re-attached
  at the committed agent offset. Pending and in-flight bytes in memory are dropped, never appended
  to the new generation: the ring re-delivers them, or they become the gap marker above.
- *Retry after an uncertain commit* ("Uncertain outcome" above) may only re-publish the same capture
  whose records are already written and fsynced; a batch is never appended a second time.
- *Shutdown and gateway restart.* Jobs that did not finish within the 5 s shutdown budget are
  abandoned with the process; the next boot has no memory state and derives everything from the DB
  and the directory (crash recovery below), creates the hub with `hub.committed` = the DB values,
  and the first attach replays from the committed `agent_offset` (agent hosts with the same epoch)
  or writes a gap marker (no ring, or the agent epoch changed).
- *Guarantee.* Every agent byte up to the committed agent offset appears in `.out` **exactly
  once**, or lies inside an interval recorded by a gap marker that carries its position and length;
  nothing past the committed offset is ever assumed recorded. Tests (#19, extended): kill the worker
  after the swap, during an append, after the fsync and at `COMMIT`; fill the per-sid and the
  process cap during a commit; restart the gateway mid-burst; each asserts no duplicate and no
  unmarked hole by comparing the decrypted `.out` with the agent stream.

**Seal, roll, close.**

- `phys_len`: `live` and `recovered` = 96 + Σ(25 + len) over the committed DATA; `sealed` = that +
  73. At most one `live` per kind, always last; `sealed` and `recovered` never become live again.
- **Roll** at 90 % of a §12.1 limit (`Writer.should_roll()`), after a successful checkpoint: SEAL
  (loop) → fsync → publish `sealed` → open the next generation.
- **Close** (exit, teardown, kill): final checkpoint, seal both kinds, publish. `teardown()` stays
  synchronous and schedules `finalize()`; shutdown awaits pending finalizers ≤ 5 s. A finalize that
  never ran is the crash case below.

**Cap** (replaces `_maybe_cap`'s copy, catch-up and `os.replace`; the live writer is never touched):

1. Trigger at a checkpoint when Σ plain_len of a kind ≥ `TRANSCRIPT_MAX_BYTES` (env unchanged).
2. Roll both kinds (sealed + new live generation, published as above); output keeps flowing.
3. Off the loop, from a reader snapshot of the prefix P (every generation before the new live
   ones): build one new generation T per kind with exactly 3.7's kept content (`.out`:
   `GAP_MARKER` + the last `TRANSCRIPT_KEEP_BYTES`; `.cast`: header line ≤ `CAP_HEADER_MAX` + gap
   event + whole lines of the last KEEP bytes), reserved and created like any generation, sealed,
   fsynced (+ directory), then `verify_full` read-back.
   The compactor pins P (gen_ids, counts and its own fds) at step 3 and reads only through them.
4. A coordinator job (lease) → barrier → one isolated transaction per session: the typed cap check
   above revalidates that the committed list still starts with exactly P and that `list_epoch` is
   the one seen at step 3; a stale result (P changed, the session was erased, archived, migrated or
   its writer replaced) → T retired, nothing published. Otherwise each descriptor P ‖ L → T ‖ L
   (L = the committed generations after P, read inside the transaction), T `published`, P
   `retired`. Then `list_epoch += 1` (today's `out_gen`), then `retire(P)`.
5. Abort (teardown, I/O error, ENOSPC): T retired, nothing published, retry after
   `CAP_RETRY_SECS`.

**Merge.** When a descriptor would exceed 256 generations (many writer restarts), the same
procedure without truncation: T = the exact concatenation of P, offsets unchanged, no `list_epoch`
bump. A merged `recovered` generation becomes part of a sealed T (the mark described how it
ended, not its content).

**Crash recovery** (at every boot, after keyring, restore apply and schema, **before** reconcile
creates hubs and before recording routes serve; the same reconcile runs for one sid at writer
start). The directory is listed through its fd without following links and compared with the
ledger and the descriptors:

| Interrupted after | Found | Recovery |
|---|---|---|
| RK drawn, insert not committed | nothing | nothing |
| RK committed | `session_keys` row, no descriptor | nothing (empty recording) |
| reservation committed, create not recorded | `reserved` row, file absent | delete the row |
| reservation committed, create not recorded | `reserved` row, file present | **ambiguous ownership**: row → `collision`, file left in place as an orphan (never unlinked by recovery) |
| create recorded; header partial, or records written (fsynced or not, either kind, directory fsynced or not), publication not committed | `created` row (± file) | unlink only if `fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW)` matches the row's (`dev`, `ino`) and no authentic descriptor lists the gen; row → `gone`. Never committed, the DB offset predates it → replayed from the agent ring at the next attach |
| publication committed | `live` entry, maybe bytes past `phys_len` | `live` → `recovered` at the committed counts (one publication); bytes past `phys_len` are never read, sealed or served |
| SEAL written, not published | `live` entry without the SEAL | `recovered` (the SEAL is a trailing byte) |
| seal published | `sealed` | nothing |
| cap/merge T written, not published | T `created` | unlink T (identity check as above) |
| cap/merge published, P not unlinked | P `retired` | unlink P (identity check as above) |
| migration generation written, not published | `created` + plaintext | unlink the generation; plaintext stays (`tx_migration` still `pending`), retried |
| migration published, plaintext not unlinked (one or both kinds) | descriptor + `tx_migration` `converted` | §12.11.5 step 6, per kind |
| — | file with no ledger row, a `collision` row, a `created` row whose inode differs, or a header that does not authenticate under its sid's RK | **orphan**: left in place, never served or backed up, listed in System health (Owner can delete it from there, audited) |
| — | ledger `reserved`/`created`/`retired` but an authentic descriptor lists the gen | never deleted; integrity alarm |
| — | descriptor lists a file that is missing or shorter than `phys_len` | `status = damaged`; readers refuse (`transcript.damaged`); alarm |

**`recovered` means:** the generation ended without its SEAL (crash, kill, I/O error) at its last
committed prefix. It is information about how the generation ended, not a certificate of its bytes:
those are proven only by a verified read. Recovery never resumes its nonce sequence, never appends
to it and never seals an unknown tail. Readers treat it like a sealed generation for ranges; the
full check (§12.11.2) proves the prefix and reports "ended by interruption" as information. The
codec accepts a generation with zero DATA records (needed by the test vectors and by a SEAL-only
roll edge); the runtime never publishes one (an unpublished empty writer is retired at close).

**Rollback limit** (V3-H2): a MAC stops edits, not the replay of an older authentic DB together with
older files (N5); the `keys.wtk` epoch, compared with `tx_state.keyring_epoch` at boot (§12.11.0),
only catches a DB older than the key file across an epoch change. No per-commit marker outside the
restorable set is added in 3.8.

#### 12.11.2 Readers (contract 2)

One module, `gateway/app/txstore.py`; nothing else opens a generation, decodes a descriptor or
unwraps an RK (a source-scan test, like `conntypes_test`).

| Call | Does |
|---|---|
| `open(sid, kind, *, access)` → `Snapshot` | `access` is the `txstore.Access` object produced by the route's own authorization step (principal, route, the authz decision and the revocation epochs read **before** that decision), never a purpose string. Decode the descriptor (MAC, installation, sid, kind, flags, RK envelope hash), refuse tombstoned / `damaged` / `absent` / corrupt / `quarantined` always; a recording in `status = recovery` (moved there one at a time by the Owner-recovery action of §12.11.4, which lifts **only** the continuity quarantine) opens only for an `access` from the Owner-recovery route, unwrap the RK, open and check the fds of the generations, verify each header against the descriptor's `hdr_mac`, record `list_epoch`; then the linearisation check below. Plaintext (`PlainSnapshot`, same API, one fd) only for a (sid, kind) whose `tx_migration` row is `pending` and whose file still matches the row's (`dev`, `ino`, `size`, `mtime_ns`). Refused as a downgrade (`transcript.downgrade`, alarm): a plaintext file for a sid that has a descriptor, an RK, a descriptor with the `converted` flag, or a `tx_migration` row in any other state (`converted`, `unlinked`, …) — **even if its descriptor is missing** — a plaintext not in the inventory, and any plaintext once `recordings_format = wtx1`. |
| `Snapshot.length` | committed logical length (Σ plain_len) |
| `Snapshot.read(start, end, *, budget)` / `iter(start, end, *, chunk, budget)` | plaintext of [start, end) |
| `tail(sid, kind, limit, *, end=None)` | (bytes, end, epoch) of the last `limit` committed bytes, or up to `end` |
| `verify(sid, *, budget)` | full integrity report (below) |
| `exists`, `last_output_at`, `stats` | descriptor data, no file I/O |

**Range rule (V3-H3).** The bytes returned are reached only through (a) an index authentic under
K_idx for exactly the descriptor entry's (gen_id, data_count), its entries checked against
`plain_len`/`phys_len`, then a forward parse from the nearest entry ≤ start that verifies every
record (tag, seq succession, type) up to the last byte returned; or (b) a verified parse from
seq 0, within the budget, refused beyond it. The offset of a returned byte = authenticated entry
offset + Σ len of verified records. A rebuilt index is the by-product of a verified parse, written
as `.idx` (tmp `O_EXCL` → rename) for `sealed`/`recovered` generations only, one entry per 1 MiB of
plaintext; the hub keeps an in-memory index of its own live generation, built from the records it
wrote, for live tails. A range read proves the returned bytes, their offsets and the descriptor;
**not** the records outside its window (that is `verify`). Bytes past the committed prefix are
never read; inside it, a short file, bad tag, gap or a SEAL below the watermark → `transcript.corrupt`
(System health alarm, audited, never cached).

**Snapshot isolation.** The fds are opened at `open()`, so a concurrent cap, merge, archive, purge
or migration cannot change what a snapshot reads (an unlinked inode stays readable through the fd).
A reader whose offsets must match the hub (resume, OSC 133) compares `list_epoch` exactly as it
compares `out_gen` today and falls back the same way.

**Revocation and the linearisation point (H4).** Two in-memory counters, both bumped
**synchronously on the loop** (no `await` between the state change and the bump):
`revocation_epoch[sid]` (erasure, quarantine change, archive/purge, live-share or replay-link revoke
of that sid) and the global `access_epoch` (any role, binding, permission, account disable, token
or session revoke). Erasure step 1 (§12.11.4) adds the tombstone and bumps the sid's counter in the
same synchronous section, before any unlink. A snapshot is valid only if, **after** all its fds are
open, a synchronous check on the loop finds both counters equal to the values captured in `access`
before the authorization decision, the sid not tombstoned and not quarantined (unless Owner
recovery). That check is the linearisation point: the snapshot is as if authorization, descriptor
read and fd open all happened at that instant. A failed check closes every fd of the snapshot and
retries once from the authorization step; a second failure → refused (the route's own 404/403).

**Check points while serving.** The same synchronous check runs (a) before a cached response is
served and again before a computed one is put in a cache, (b) before **each** emitted chunk of a
stream (≤ 64 KiB plaintext, one DATA record or less; also for `PlainSnapshot` and for redacted
output), and (c) before a single-shot response is handed to the transport. A changed sid counter
or a tombstone → the stream is aborted (connection reset, no trailer; audited). A changed global
counter → the stream pauses and re-runs the route's own authorization for its principal (the same
dependency, share-token or replay-token lookup); denied → aborted. Every recording response larger
than 64 KiB is streamed under check (b); the only single-shot bodies are the ones built whole with
a route cap (preview, text view, `/api/replay/text`, search results), checked once at (c).

**Expiry (recheck ee2068b, R-H3).** `access` carries `not_after`: the earliest time limit the
authorization relied on — a time-bound binding's `expires_at`, the share link's or replay token's
expiry, the login session's absolute and idle expiry, and the step-up window when the route
required step-up. Each check (a)–(c) also compares the monotonic clock with `not_after`; past it →
the stream pauses and re-runs the authorization as for a global bump; denied → aborted. An expiry
needs no counter bump. Because a stalled transport never reaches the next check, every open stream
also has a timer that fires at `not_after` and on every counter bump: it runs the same check and,
on a refusal, closes the transport and sets the worker's cancel flag.

**Commit/bump fence (R-H3).** A revocation is a DB commit on the DB thread followed by work on the
loop; a check that ran between the two would pass on old counters. Closed by **bump before commit,
re-check after**: every access-reducing write (the lists in "Revocation" above) first, synchronously
on the loop, bumps the counter(s) and sets `fence_pending` for that scope (the sid, or global),
then submits its transaction; while a fence is pending every check in its scope fails into the
re-authorization path, and re-authorization **awaits the fence** (commit or rollback) before it
queries. After the commit or rollback the counters are bumped again and the fence cleared.
Re-authorization captures the counters before its query and checks them again after its fds are
open; a mismatch repeats once, then refuses. A refusal closes every fd of the snapshot; each
re-authorization builds a fresh `access`, never reusing the previous one. **Writers in another
process** (`python3 -m app.admin` `passwd`, `logout-all`, `disable-2fa`, `sso-only`, `roles` while
the gateway runs) increment a persisted `tx_state.access_gen` in the same transaction as their
change; the gateway polls it every second and bumps `access_epoch` when it moved (a poll that fails
twice in a row also bumps it). For those writers the linearisation point is the poll that observes
the change, so the stated delay is ≤ 1 s plus the two-part bound below.

**What a revocation stops** (replaces the earlier "≤ 64 KiB + 64 KiB" figure, which did not follow
from these rules; recheck R-M3). Two separate statements:

1. *Application guarantee.* From the linearisation point of a revocation or expiry (the fence for
   in-process writers, the observing poll for others), the application authorizes **no further
   unit** of that stream: at most the one unit whose check had already passed — one chunk of
   ≤ 64 KiB plaintext, or one single-shot body up to its route cap — is handed to the transport,
   and no new decrypt is started for the stream (a worker inside one record finishes it, its output
   is discarded).
2. *Transport, not recallable.* Bytes already handed to the transport — the ASGI server's buffer,
   TLS, the kernel socket send buffer, Traefik or any proxy, the browser — are outside the
   application and cannot be recalled. Their amount depends on the send buffer and proxy buffering
   and is **not bounded by this design**; no end-to-end byte figure is promised. The test (#15)
   asserts statement 1 only: no unit is authorized after the fence.

**Caches** are keyed by (sid, kind, descriptor version, generation-list digest, redaction policy
version, `revocation_epoch[sid]`, `access_epoch`) and are dropped on any bump of those counters;
an entry whose key no longer matches is never served.

| Reader today | Protected volume | Behaviour kept |
|---|---|---|
| `read_tail(sid, limit)`, fresh attach (`attach_replay`) | `tail(sid, out, limit)` | up to the last commit (= today's flushed boundary: both move at the checkpoint); `ALT_SCREEN_RE` stripping unchanged; `span` = (committed `.out` end, limit, `list_epoch`) only if both are unchanged across the read (replaces `_flushed_size`) |
| `read_tail(…, end=cutoff)`, resume/unlock (`_resync`) | `S = await hub.commit_now()` (forced checkpoint), then `tail(sid, out, limit, end=S.out_len)`; cutoff = `S.out_len` | exact logical offset; a failed commit → cutoff `None` → today's drain-queue path |
| attach/resync of a session the user may control | as the two rows above, under the websocket's own authorization (`access` built from the ws principal) | unchanged |
| `/api/sessions/{sid}/preview` | `tail(sid, out, 32 KiB)` | unchanged |
| `transcript_text` (txt view, `/api/replay/text`) | `Snapshot.read` of the last `TEXT_VIEW_TAIL` or all | same transformation, same masking |
| `search_transcripts` | `tail(sid, out, SEARCH_READ_CAP)` per session; `SEARCH_TOTAL_CAP` counted on decrypted bytes | past the budget, metadata only (as today) |
| `/api/sessions/{sid}/transcript?format=out\|cast` (`FileResponse`, authenticated download, unredacted) | streamed from `Snapshot.iter`: `Content-Length` = length, `Accept-Ranges: bytes`, one Range on **plaintext** offsets clamped to the logical length (206; start ≥ length → 416 with `Content-Range: bytes */<length>`; several ranges → 200 full), ETag = SHA-256(sid ‖ kind ‖ descriptor version ‖ generation list ‖ committed watermark), `If-Range` only on an equal ETag, `Cache-Control: no-store`. Headers are sent only after the parse up to the first returned byte has verified; corruption found later aborts the connection (no trailer, `transcript.corrupt` audited) | byte-identical to the plaintext file the same committed history produces (the generations concatenated); RBAC, step-up and token checks run before `open` |
| replay link creation (`share_api.py` `[replay]`) | `exists(sid, cast)`, not tombstoned / quarantined / `recovery`, under the creator's authorization | no link for a `recovery` recording |
| replay link lookup (`cast_path.exists()`) | `exists(sid, cast)` and not erased / quarantined / `recovery`; `access` built from the link token, **not** from the authenticated-download authorization | the same 404 for every failure |
| `/api/replay/cast` (public, `redacted_cast_file`) | `.cast` via `Snapshot.iter` into an incremental `redact_cast` (line buffer ≤ `CAP_HEADER_MAX`, longer lines refused), on the decrypted logical stream (record boundaries invisible to the redactor) | cache key as above, with the redaction policy version; checked before publish and before serve |
| `/api/replay/text` (public, conditional masking) | `Snapshot.read` of the last `TEXT_VIEW_TAIL` through the same masking as today, link-token `access` | same output; same cache rules |
| OSC 133 (`out_pos`, scanner, `span`) | logical offsets of the `.out` stream; `out_gen` → `list_epoch` (bumped only by a cap or by a migration of a live session) | unchanged |
| `transcript_stats` stat-walk | Σ `phys_len` from descriptors (+ legacy dirs until migrated) | — |

**Budgets** (constants in `txstore.py`, each with a test):

| What | Limit |
|---|---|
| request-path decrypt workers (all readers) | one global semaphore of 4; wait ≤ 5 s, then 503 `transcript.busy` |
| parse before the first returned byte | ≤ 1 MiB with an index; ≤ `TRANSCRIPT_MAX_BYTES` + `TRANSCRIPT_KEEP_BYTES` without, then `transcript.limitExceeded` |
| index | `verify_index(max_entries=65 536)` |
| search | 4 MiB per session, 128 MiB per query, 20 results (unchanged) |
| `verify` from System health | ≤ 256 MiB per pass, background, off the loop; a resumable cursor (sid, kind, gen_id, seq, offset) carries a larger generation over several passes; the cursor is discarded if the descriptor version changes |
| open snapshots / fds | ≤ 64 snapshots process-wide, ≤ 4 096 generation fds; beyond → 503 `transcript.busy`; a snapshot with no read for 60 s is closed |
| bytes processed per request | ≤ the route's own cap (download: the logical length requested; replay cast/text: `TRANSCRIPT_MAX_BYTES` + KEEP; preview/tail: 1 MiB + its limit), counted across **all** generations of the request, not per generation |
| bootstrap / resume scans | the index rule above per generation, and ≤ 2 × `TRANSCRIPT_MAX_BYTES` parsed per request in total |
| a worker after cancel | checks a cancel flag between records; stops within one record (≤ 64 KiB decrypt); its fds are closed in its own `finally` |
| caches | descriptors keyed (sid, kind, version); RK ≤ 256; redacted cast 1 entry; all keyed and dropped as in "Caches" above |

Each route of the table above has an admission check (semaphore + fd budget) before `open` and a
cleanup in the route's `finally` (snapshot closed, semaphore released) — a test per route.

**Full integrity check** (`verify`, never on a request path): descriptor; per generation: header,
every record, seq succession, count / plain_len / phys_len equal to the descriptor; `sealed`: SEAL,
the tag hash and EOF exactly at `phys_len` (a trailing byte is an error); `live` / `recovered`:
prefix only (trailing bytes reported as information); both kinds present with the same RK hash,
except a historical pair recorded with one kind only (a 3.7 session without `.cast`, inventoried as
`missing`, or a descriptor of one kind created by migration): reported as "one kind only", not as
corruption. Used by System health (rolling), by backup (on the bytes it copies), by restore (every
staged recording) and by migration (read-back).

#### 12.11.3 Backup coherence (contract 5)

**Mutations that take the barrier** (exhaustive; a test enumerates the call sites): RK creation;
generation reservation and `created` record; checkpoint publication; seal; roll; writer change
(including the agent offset/epoch: no other code writes `sessions.agent_epoch/agent_offset` on a
protected volume); cap and merge publication; migration inventory, publication and per-kind
`unlinked` record; `recordings_format`; archive (`archived_at`) by **both** paths
(`archive_closed_transcripts` and `delete_session`/`purge_host`); purge; adoption or deletion of a
session row that owns a recording; boot/housekeeping recovery writes (ledger, `status`); erasure;
quarantine and recovery-status changes; `keys.wtk` publication (MK rotation) with
`keyring_epoch`. Unlinks never take it: they go through `retire(gen_id)` (and the migration's
identity-checked unlink), which defer while the gen or the legacy inode is pinned.

**One snapshot function, every path (H2).** `txstore.backup_snapshot()` is the only way any backup
reads recordings. Who calls it:

| Path | Snapshot taken by |
|---|---|
| in-app download, scheduled, cloud / SFTP / FTPS upload, safety copy before a restore, backup "without recordings" | the gateway process, under its barrier |
| `hostops backup --live` (host script, other process) | the running gateway, through a local control socket `DATA_DIR/.ctl/backup.sock` (directory 0700, owned by the gateway uid; peer checked with `SO_PEERCRED`: uid 0 or the gateway uid); the gateway runs the same function and streams the WTS1 file back. No socket answer while the boot lock is held by a running gateway → **refused** (never a direct read of a live volume) |
| `hostops backup` with the app stopped | the host process itself, after taking the boot lock (§12.2: process exclusivity stands in for the barrier), same function |
| verify / staging of an archive | no snapshot: reads the archive only (§12.10) |

**Control socket protocol (recheck ee2068b, R-M1).** The socket serves live backup only; any
other use needs its own design.

- *Creation* (boot, under the boot lock, after crash recovery, before routes serve): `DATA_DIR/.ctl`
  is opened as a directory fd with `O_NOFOLLOW` and checked on that fd (directory, owner = gateway
  uid, mode 0700; otherwise boot alarm and no socket → live backup refused). A leftover
  `backup.sock` is unlinked through the dir fd only if `fstatat(…, AT_SYMLINK_NOFOLLOW)` shows a
  socket owned by the gateway uid; anything else → alarm, no socket. The socket is bound through
  the dir fd, mode 0600. The spool directory `.ctl/spool/` is emptied at the same point.
- *Peer check* before reading any byte: `SO_PEERCRED` uid, as seen in the gateway's namespace, must
  be 0 or the gateway uid; otherwise the connection is closed and audited (peer uid, pid). A host
  root that the container's user namespace maps to another uid is refused (fail closed; the
  documented path is `docker exec` into the container as root).
- *Framing.* Each frame = 4-byte big-endian length + payload. Requests are JSON objects ≤ 4 KiB:
  `{"v": 1, "op": …, "id": …}` plus only the op's allowlisted keys; an unknown version, op or key,
  a larger frame or invalid JSON → one `error` frame and close. No secret crosses the socket in
  either direction except the archive bytes themselves; the archive is in the form the in-app
  download of the same profile produces (its encryption per §12.10).
- *Operations* (the only ones):
  - `snapshot.start {profile, recordings: "all" | "none"}` → the gateway runs `backup_snapshot()`
    into a private spool file (`O_EXCL`, 0600, random name), fsyncs it, then runs the **full
    archive verification** (§12.10 verify) on the spool. Only after it passes: `{"ok": true,
    "snap": <id>, "size": n, "sha256": h, "unpacked": u}` (`u`: the exact size of its tar stream,
    which hostops declares in the WTBK2 header, §12.10.1). Before that nothing of the container is sent; a failed
    snapshot or verification → `{"ok": false, "code": "backup.busy" | "backup.failed"}`, spool
    unlinked. Free disk is checked first (estimated size + 10 %), else `backup.noSpace`.
  - `snapshot.read {snap, offset, length ≤ 1 MiB}` → a header frame `{"ok": true, "offset",
    "length"}` and one data frame read from the spool only.
  - `snapshot.release {snap}` → spool unlinked, `{"ok": true}`.
- *Timeouts and holds.* First request ≤ 10 s after connect, then ≤ 60 s between requests; each
  response frame must be written within 30 s (a slow peer is disconnected). `snapshot.start`
  answers within 15 min or fails `backup.busy`. The barrier and the recording pins are held only
  during snapshot steps 1–4 under their own budgets (VACUUM 120 s) and **at most 10 min in total**;
  beyond → the snapshot is aborted (`backup.busy`), barrier and pins released. Pins end when the
  spool is complete (it is a copy); a ready spool lives ≤ 15 min, and ≤ 60 s without a read.
- *Concurrency.* At most 2 connections and **one** snapshot in flight process-wide (shared with the
  in-app and scheduled backups' slot); a further connection is closed at accept, a further
  `snapshot.start` gets `backup.busy`.
- *Disconnect.* On EOF, reset or timeout at any stage: a snapshot already submitted to the worker
  is owned by that worker, which checks a cancel flag between steps and on exit unlinks the spool
  and releases the barrier, pins and fds; a request not yet submitted is dropped by the connection
  handler, which owns it until submit. Nothing is kept for a later connection.
- *Consumer side* (`hostops backup --live`): wraps the bytes in WTBK2 as they arrive (§12.10.1;
  the last chunk only after length and SHA-256 matched the `snapshot.start` answer) into the
  script's temp file in the destination directory, which `backup.sh` verifies and then publishes; a partial output is deleted and never merged with a retry (a retry is a new
  `snapshot.start`, a new file). Every op is audited (peer uid/pid, op, size), never with secret
  material. Tests: foreign uid, symlinked or stale socket, slow peer, disconnect after submit, a
  second concurrent start, hold limits.

Backup "without recordings" still snapshots the journal head and lists every recording as
`not-requested`, so a restore never mistakes it for a backup that lost them.

**Backup snapshot** (`backup_snapshot`):

1. Await the barrier. On the DB thread: `VACUUM INTO` a private temp file (time budget 120 s:
   `sqlite3` interrupt beyond it, backup fails `backup.busy`, barrier released); read the
   `keys.wtk` bytes and the volume journal bytes up to its head (member, length and SHA-256 fixed
   here); pin every gen_id listed by the descriptors **read from the VACUUM copy** (never from the
   live connection) and open their fds; for each `tx_migration` `pending` row, open and pin the
   legacy plaintext fd (identity checked against the row), so a migration cannot unlink it before
   it is copied. Release. The barrier is held for the whole `VACUUM INTO` (it is not
   "milliseconds"): it delays publications only (the §12.11.1 backpressure applies); terminal output
   keeps flowing. Duration is measured in the performance gate (§9).
2. Ownership of the pins and fds passes to the worker **at submit**: a cancellation before submit
   releases them in the coroutine; from submit on, only the worker's own `finally` releases them
   (through the thread future's done-callback), never the awaiting coroutine — a cancelled request
   does not unpin a running copy. `retire` then unlinks what it deferred.
3. Worker, **per recording pair** (all generations of `.out` and `.cast` of one sid), two passes on
   the pinned fds:
   - *Verify pass* (nothing emitted): every generation of both kinds, exactly `phys_len` bytes,
     header, every record, counts, SEAL for sealed, with the RK from the VACUUM copy. A pair that
     fails is **excluded as a unit** (§12.11.8 Q3): no member of it is written, manifest entry
     `excluded` with the reason, System health alarm naming it, the backup continues.
   - *Emit pass:* copy exactly `phys_len` bytes per generation into `transcripts/<name>.wtx` (tar
     size = `phys_len`), re-verifying while copying. A mismatch here (the media changed under a pin)
     cannot be withdrawn from a streamed WTS1, so the container is **abandoned** (temp removed) and
     rebuilt once from step 1 with a new content key and that pair excluded; a second failure fails
     the backup.
   No plaintext is written to disk by either pass (decrypted bytes live only in bounded memory for
   the verification). `.idx` files are never archived. Legacy plaintext is copied from its pinned fd
   through the current allowlist and listed as `legacy`.
4. **Corruption ≠ fault.** Only an authentication / structure failure of the recording itself
   excludes a pair. An I/O error (EIO), disk full, a DB, keyring or journal error, or a budget
   overrun fails the whole backup: temp removed, pins released, nothing published (§12.10). The
   worker keeps the §12.10 budgets.

**Content manifest** `wts-content-2` = v1 + `recordings: [{sid, kind, state, generations: [{gen,
phys_len, state}]}]` with `state` ∈ `included` \| `legacy` \| `excluded` (+ `reason`) \|
`not-requested` \| `one-kind` (the other kind never existed); `erasure_journal: {member:
"erasures.wtj", length, sha256, head: {n, mac}, attested: [{destination id, n, time}]}`. Member
allowlist: the v1 members, `transcripts/<sid>.<k>.<gen>.wtx` named by an `included` entry,
legacy files named by a `legacy` entry, `erasures.wtj`; nothing else. The manifest, the journal
member, the descriptors and RK envelopes of the DB copy, `keys.wtk` and the DB's `erasure_head`
must agree (head in DB = head in manifest = last entry of the member). The restore reader accepts
v1 and v2; a **v1** content (PR4-era backup) may contain plaintext 3.7 transcripts: they are
restored as `legacy` and migrated (§12.11.5), never treated as "no recordings".

**Restore of recordings** (extends §12.10 stage/apply):

- *Stage:* every `.wtx` member is listed in the manifest and named by a descriptor of the staged DB
  (otherwise refused); every staged descriptor is decoded with the staged keyring and RK envelope
  and every generation passes `verify` within the restore budget; member size == `phys_len`
  exactly. A descriptor whose generation is absent → refused, unless the manifest lists that
  recording as `excluded` or `not-requested` → `status = absent` ("not in this backup"); `one-kind`
  → the missing kind is `absent` without alarm. The journal member must match the manifest's
  length, SHA-256 and head.
- *Apply:* the §12.10 flag journal, unchanged. Immediately before the switch, under the boot lock,
  the erasure sources are reconciled **again** (§12.11.4 "Continuity at restore"): an erasure made
  between stage and apply is in the live volume journal, which is kept next to the staging and is
  never replaced by a shorter candidate. At the boot after it, before readers: erasure re-apply,
  `live` → `recovered`, ledger rebuilt from the restored DB against the files present. Both steps
  are idempotent after a crash. Files present that no restored descriptor lists (the R-M1 "live transcripts kept" case,
  same installation) are orphans (listed, never served); another installation's live `transcripts/`
  goes to quarantine as in R-M1.

#### 12.11.4 Erasure (contract 3)

**Four operations, kept apart:**

| Operation | Effect | Survives a restore? |
|---|---|---|
| archive (`archive_closed_transcripts`, `delete_session`, `purge_host`) | `archived_at` set; never served (as in 3.7, archived files are not readable through the app) | yes, archived — **unless** the backup was taken before the archive: then the recording comes back un-archived (readable again). The UI says so next to the backup date ("recordings archived after this backup are restored as active") |
| purge (janitor, `archived_at` + `ARCHIVE_RETENTION_DAYS`) | descriptors, RK and files deleted; **no tombstone** | the restored copy keeps the state it had in the backup (archived → purged again by the next janitor pass; active → see the row above). Only an erasure is guaranteed to survive a restore |
| erasure (explicit, §12.11.8 Q1) | tombstone + RK destroyed + files retired | re-applied (below) |
| quarantine | recordings not served pending proof | — |

**What "key destroyed" means.** The active RK envelope row is deleted and the unwrapped RK dropped
from memory caches. Copies may remain, outside this guarantee, in the SQLite WAL and free pages
until checkpoint/VACUUM, in filesystem or VM snapshots, in process memory already paged out, and in
backups taken earlier (which are authorized copies and expire with their retention, §11.4). The
journal keeps the sid, the time and the RK hash: metadata that can be correlated with other logs,
though it holds no terminal content.

**Journal** `DATA_DIR/erasures.wtj` (§12.5), all integers little-endian:
header `"WTJ1"` | ver u8 = 1 | reserved 3 B = 0 | installation id 16 B (24 B); then entries of 97 B:
`n u64 (1, 2, … no gap) | time u64 ms | sid 16 B | kinds u8 (1 = out, 2 = cast, 3 = both; other
values refused) | rk_hash 32 B | mac 32 B`, mac = HMAC-SHA-256(K_erase, `"wt/v1/wtj-entry"` ‖
installation id ‖ previous mac (32 zero bytes for n = 1) ‖ entry without mac), K_erase =
HKDF(KWK, "wt/v1/erase"). Head = (n, time, mac). Cap: 2²⁰ entries (≈ 100 MiB); at 90 % a System
health warning, at the cap erasure is refused (`transcript.erasureJournalFull`) until a later PR
defines compaction — the confirmed history is never truncated. Appended with `O_APPEND`, fsync
(+ directory at creation). **Committed head** = the DB's `erasure_head`, written in step 2 below.
**Incomplete tail:** bytes after the last whole authentic entry are allowed only beyond the
committed head (a crash during step 1): the boot copies the journal up to the last authentic entry
into a new file (tmp `O_EXCL` → fsync → rename → directory fsync) and keeps the cut bytes as
`erasures.wtj.tail-<time>` for diagnosis. A partial or non-authentic entry at or before the
committed head is never repaired: it is the quarantine case below.

**Order of `erase(sid)`** (session not live, else 409 as `delete_session`):

0. Lease → barrier: the **erase intent** (R2-H1): one row `tx_erase_intents(sid, kinds, since)`
   committed in its own transaction (the Store's connection runs `synchronous=FULL`), before
   anything is appended. It is deleted only inside step 2's transaction. A crash before it commits
   leaves nothing (not erased); an uncertain COMMIT is the `erasureUncertain` case below. The sid
   is tombstoned in memory **before** the intent reaches the database writer and stays so unless a
   ROLLBACK is confirmed (recheck 6678938, R3-M1). A request cancelled while that transaction (or
   step 2's) runs leaves the state `intent-cancelled` / `commit-cancelled`: further erasures are
   refused, and the janitor, woken at once, settles it from the database (`resume_intents`: intent
   + entry → step 2 again; intent without entry → steps 1–2; neither → rolled back, the sid is
   served again), re-reads the committed head and lifts the state; if the process dies first, the
   boot completes the intent. Whenever the sid ends erased, the janitor also unlinks the sid's
   `retired` generations through the pin-respecting `retire` path, as erase does (recheck 1c4bd4a,
   R4-M1), including when the cancelled request's step 2 had already committed. That cleanup is
   an explicit task (recheck 46097a2, R5-L1): an I/O error keeps it, retried with a backoff, and
   repeated failures raise an alarm; the RK is already destroyed either way. The journal state (damaged, uncertain, behind) is re-checked under
   the barrier before step 0, not only on entry.
1. Same barrier: append the tombstone, fsync (the one fsync allowed under the barrier: ≤ 97 B,
   with its own time budget, 5 s, beyond → the route answers 503 and the boot decides from the
   file). In the same synchronous section, before releasing the barrier: add the sid to the
   in-memory tombstone set and bump `revocation_epoch[sid]` (§12.11.2): from here `open` refuses it,
   open snapshots and streams stop at their next check point, caches are dropped.
2. Same barrier, one isolated transaction: revoke the live share and the replay links (`shares`
   helpers), `DELETE session_keys`, delete both descriptors, ledger → `retired`, `erasure_head =
   (n, time, mac)`. Release.
3. `retire` the files (deferred while a running backup pins them: that backup's DB copy predates
   the erasure and still holds the RK — the accepted "copies in backups expire" limit, §11.4).
4. **Attestation (off the barrier, janitor):** per configured off-host destination, upload the
   journal as an **immutable** object `<installation id>.erasures.<n as 16 hex>.wtj` (never
   overwritten; a destination that cannot refuse overwrites uses a fresh name per upload and the
   reader takes the highest valid n), then read it back and authenticate it. Success for that
   destination → `attested_heads[destination] = (n, time, object name)`, committed. The erasure is
   **attested** when every configured destination holds a head ≥ its n. Failure → retry with
   backoff; System health: "erasure n not attested on <destination> since …", per destination.

The route answers `{erased: true, attested: bool}`; until attested, the UI says the erasure
survives restores on this volume only. Crash points: before 1 is durable → not erased (the route
never said so); between 1 and 2 → the boot re-applies; between 2 and 3 → ledger `retired` → unlinked
at boot; before 4 → retried. **Per-host erasure** (§12.11.8 Q1): the list of sids is fixed when the
Owner confirms it (sids of that host the Owner is authorized for, shown before confirming); each
sid is a separate `erase` with its own tombstone; live sessions are skipped and listed (409 each);
the result lists erased / skipped / failed per sid, and a partial failure is not reported as done.

**Every boot** (after keyring, restore apply and schema, before recovery of §12.11.1 and before
readers): verify the journal (installation id, chain, MACs, n without gaps). Missing journal with
`erasure_head.n > 0`, a journal whose entry n = `erasure_head.n` has a different mac (fork), a
journal shorter than the committed head (rollback), or a broken chain at or before the committed
head → **every recording is quarantined**, System health critical with the diagnosis (prefix /
fork / rollback); terminals and new recordings (new RKs) keep working. Journal ahead of the DB head
(crash after step 1) → re-apply steps 2–3 for the missing entries. Any tombstoned sid that still
has an RK (a restore) → destroyed the same way. Each step is repeatable after a crash.
**Erase intents (R2-H1)** are read before the journal; every sid named is tombstoned in memory
whatever the journal says. On a healthy journal, an intent whose sid the journal holds is cleared
(its step 2 ran); any other intent is an erasure whose entry was lost or never written, and it is
completed now: a new entry, then step 2 (or, while the journal is behind a restore's threshold, the
RK destroyed in the database only, the intent kept for a later boot). On a damaged journal the RK of
every intent sid is destroyed in the database and the intent is kept (nothing can be appended). So
a journal entry lost between its fsync and step 2's COMMIT can no longer leave a readable recording.
A restore carries the live volume's outstanding intents into the restored database (kept in the
restore flag across a resumed apply), also when the live erasure state is unreadable (`Live("bad")`);
a restore over a database of the same installation whose intents cannot be inventoried is refused.

**Freshness (H3).** A MAC chain proves authenticity and order, not freshness: an authentic but old
head (delayed upload, destination rolled back to an older version) is still authentic. Rules:

- Every source is compared on (installation id, n, mac of entry n, time). The **newest authentic
  head wins**: the longest chain that every other authentic source is a prefix of. An authentic
  source with a smaller n never overrides a larger one; two authentic sources that differ at the
  same n are a fork → refused.
- A destination whose newest object has n lower than the `attested_heads` recorded for it in **any**
  source (volume DB, backup manifest, another destination's knowledge) is **rolled back**: it is
  not proof, System health names it.
- Proof of freshness for a restore exists only if: the live volume journal J_v of the same
  installation is present, **or every** destination configured in the staged DB and on the current
  host answered with an authentic, non-rolled-back head. One unreachable destination, with no J_v,
  is no proof (strict choice: the erasure may have been attested only there).

**Continuity at restore** (V3-H4): candidates are the backup's journal J_b (bound by the manifest's
`erasure_journal`), the volume journal J_v (same installation, authentic) and the off-host objects
J_d (fetched from every configured destination). All must authenticate under the staged keyring's
K_erase and lie on **one** chain (each a prefix of the longest, J*); two authentic journals that
diverge → stage refused (`backup.erasureConflict`). The reconciliation runs at stage **and again
under the boot lock immediately before apply** (above), and before any quarantine is lifted.
**With proof** (rule above), every tombstone in J* is applied before access and J* becomes the
volume journal (never a shorter one), published durably together with the dataset state, repeatable
after a crash. Erasures not yet attested when the volume was lost cannot be known: that window is
the one the route and System health report while attestation is pending. **Without proof** (new
host, no destination, a destination unreachable or rolled back): the restore may proceed, but every
restored recording gets `status = quarantined`, System health says "erasures after <backup date>
cannot be proven"; a later janitor pass that obtains proof applies the tombstones of J* and lifts
the quarantine. With no independent freshness reference at all, the quarantine stays: that is the
stated limit, not a defect.

**Owner recovery mode** (route in a later PR): owner-level account, fresh factor
(`stepup.require_fresh_factor`), typed confirmation naming the backup date, audited, security
e-mail. Effect: recordings quarantined **for missing continuity proof only** move to `status =
recovery`: readable by Owners only, no live share, no replay link, no search hit for anyone else,
each read audited, UI banner "recovered without erasure proof"; the erasure guarantee is suspended
for them. A known tombstone, a recording whose RK is gone, a corrupt or damaged recording, an
absent one and a keyring-epoch quarantine are **never** opened by recovery mode. A `journal:<diag>`
quarantine (a damaged journal at boot) is opened only on the strict terms of §12.11.8 (decision
2026-11-26) and is never released to normal access. On top of those terms (R2-H1): a sid with an
outstanding erase intent is refused (`409 transcript.recoveryErasePending`). Then an **authentic
off-host proof is required on every path** (recheck 6678938, R3-H1: also when nothing was ever
committed, and when the local prefix looks complete; neither authenticates the history of a damaged
journal), read outside the barrier: no destination configured or required by a restore →
`409 transcript.recoveryNoDestination`; the configuration or any configured / required destination
unreadable → `409 transcript.recoveryUnreachable` (it may hold the tombstone); the authentic
journals read (every destination's and the readable local prefix) must lie on one chain, and none
may hold another MAC at the n of a required head (the database head, the continuity marker's
threshold) → else `409 transcript.recoveryConflict`, signalled (R3-H2: a number is never enough); an
authentic tombstone of the sid anywhere → `409 transcript.recoveryTombstoned`; a destination holding
an object named above its best authentic journal that cannot be authenticated (bad header or MAC,
partial, a name whose n does not match its entries) → `409 transcript.recoveryGap` (recheck 1c4bd4a,
R4-H2: that object may hold the tombstone; the fetch never falls back to the older copy, while a
damaged object strictly below the authentic head is covered by it — one AT that n is a gap too, and
two authentic objects at the same n, or a damaged object whose authentic prefix lies on another
branch, are a conflict, recheck 46097a2 R5-M1); no destination with an authentic
journal → `409 transcript.recoveryNoJournal` (an object with zero entries is a bare header without a
MAC and is never a journal, R4-H1); finally at least one destination's chain
must reach every required head (n and MAC) and the highest head known anywhere (attested heads, the
marker's known heads) → else `409 transcript.recoveryGap` (an unreadable database head or marker,
or a marker whose known heads overflowed, counts as a gap). The cost is accepted for the RC: on an
installation without a reachable destination holding an authentic journal, a `journal:*`
quarantine cannot be recovered. The diagnosis, the committed head, the continuity marker, the
tombstone set and the intent are re-checked under the barrier in the transaction that changes the
status. Releasing to normal access is one recording at a
time (no "release all"), each release a separate Owner action with a fresh factor, audited, with a
security e-mail; re-quarantine is allowed. A release never discharges an off-host obligation
(recheck 464852b, R6-H2): while the continuity marker keeps a gap (`unverified`), a mandatory
destination (`required`) or an overflow, or a fork has been seen, it answers
`409 transcript.releaseUnproven` even when the local journal reaches every number; only the
janitor's destination proof or the audited retire of a gone destination clears that.

**Authenticated conflict (recheck b8deb0d, R7-H1).** Two authentic journals that diverge, seen
anywhere (a destination listing two branches, two destinations, a destination against the volume,
at stage, apply, `try_prove` or a journal recovery), are recorded durably in the continuity marker
(created if there is none) and carried by the restore flag: the branch heads (n and MAC), their
common prefixes, the sids erased after the fork on any branch and the destinations (bounded:
16 heads, 512 sids, 8 destinations; beyond that the record is marked `overflow`). Every tombstone
of every branch is applied as soon as it is seen: in-memory tombstone, RK destroyed, and a durable
erase intent for each sid the local journal does not hold (an erasure on any branch wins; the boot
turns the record's sids into intents again, so a restart or a restore keeps them). While the
record exists, `try_prove`, apply, release (`409 transcript.releaseUnproven`) and both recovery
paths (`409 transcript.recoveryConflict`) lift nothing, even after one branch disappears from the
listing. It is cleared only by:

- an **Owner resolution**, `POST /api/recordings/continuity/conflict/resolve` (Owner @ all,
  `backups.manage`, real fresh factor, typed "`<n> <first 16 hex of the MAC>`"): every configured
  and required destination must answer completely (`409 transcript.conflictUnproven`); a branch
  newly visible joins the record first; the chosen head must be an authentic journal visible now
  and the newest of its line (`409 transcript.conflictBranchUnknown`), and must reach every common
  prefix and the marker's threshold, erase every recorded sid and lie on one chain with the volume
  journal (`409 transcript.conflictMissingTombstone`; an overflowed record is always refused). It is
  adopted under the barrier with the audit row in the marker's transaction; every other visible
  branch head is kept as `rejected` (later fetches skip exactly those objects), and the forking
  destinations' gap becomes the adopted head. The quarantine is lifted only by the proof that
  follows;
- the audited **retire** of the forking destination(s): when none is left the record is closed and
  its sids stay erase intents. The permission is bound to the recovery route's own
authorization (`access`, §12.11.2), not to a parameter.

#### 12.11.5 Migration of plaintext recordings

A background job (janitor), one session at a time **under its lease**: closed sessions first, then
`arhiva/` files, then `lost` sessions. A live session is converted at its writer start, under the
lease, before the hub opens its first generation (attach waits, bounded by 2 × 64 MiB of AES; at
most 2 conversions at once during the boot reconcile); `list_epoch` is bumped for it.

**Inventory (H5).** At the first boot of a protected volume, before any migration or writer, one
listing of `transcripts/` and `arhiva/` through their fds (no links followed) fills `tx_migration`
in one transaction: per (sid, kind) the directory, name, `dev`, `ino`, `size`, `mtime_ns`, state
`pending`; a kind of a sid that has the other kind but not this one → `missing` (a legitimate
one-kind recording, not an error); an `arhiva/` file whose session row is gone → `orphan` (migrated
like the others with `origin = orphan`; readable only by owner-level accounts through the
authenticated download route, listed in System health). Anything outside the §12.10 allowlist, a
link, a non-regular file or `st_nlink ≠ 1` → `failed` with the reason, never migrated, listed. A
plaintext file that appears later and is not in the inventory is never served and is reported.
The inventory is the only source of "this sid may still be plaintext" (§12.11.2 `open`).

**Exclusivity.** Each step below runs under the sid's lease, which the coordinator, archive,
purge, erasure and reconcile also take, so no other modifier of that sid runs meanwhile.

Per session (`.out` and `.cast` as a pair; each kind tracked separately in `tx_migration`):

1. Open the plaintext through the `transcripts/` (or `arhiva/`) dir fd with `O_RDONLY|O_NOFOLLOW`;
   `fstat` must match the inventory row (`dev`, `ino`, `size`, `mtime_ns`), regular, `st_nlink ==
   1`; otherwise → `failed` (changed since inventory), listed. Free space ≥ 2 × size + 64 MiB, else
   postponed (`disk`). The fd is kept until step 6.
2. RK: create if absent (`origin = migrated`, or `orphan`).
3. Per kind: reserve, create, encrypt from the pinned fd while hashing the plaintext (SHA-256),
   seal, fsync, directory fsync. No truncation: the generation holds the whole file.
4. `verify_full` read-back: decrypted SHA-256 and length equal the plaintext's, and the pinned fd's
   `fstat` is still the row's (otherwise retry later). The SHA-256 goes into the row.
5. Lease → barrier, one transaction: both descriptors (`sealed`, flag `converted`), ledger
   `published`, `tx_migration` → `converted` with the SHA-256, `archived_at` = the file's mtime for
   `arhiva/` files (the retention clock is kept), `list_epoch` bump for a live session. From this
   commit, plaintext for this sid is a refused downgrade (§12.11.2), even if its descriptor were to
   vanish later.
6. Per kind, **identity-checked unlink**: `renameat2(dirfd, name, dirfd, ".wt-del-<random>",
   RENAME_NOREPLACE)`, then `fstatat(dirfd, ".wt-del-<random>", AT_SYMLINK_NOFOLLOW)` must equal
   the pinned fd's (`dev`, `ino`, `size`, `mtime_ns`) and the row's; then `unlinkat` of that private
   name, directory fsync (the effective directory: `transcripts/` or `arhiva/`), row → `unlinked`
   (committed per kind). A mismatch renames the file back (`RENAME_NOREPLACE`; if that fails it
   stays under the private name, listed), keeps it, sets `failed` and raises an alarm. **Only the
   verified inode is ever deleted; unverified plaintext is never deleted.**

**Crash and partial unlink.** At boot, per row: `converted` with the file present → repeat step 4
against the published generation, then step 6; `converted` with the file already absent (crash
after `unlinkat`, before the row update) → `unlinked` after checking that no `.wt-del-*` name
holds it (a leftover private name with the row's identity is unlinked; with another identity it is
listed); `pending` with a published descriptor cannot occur (step 5 is one transaction) and is an
integrity alarm. A layout outside this model (both a descriptor without `converted` and a
`pending` row, two files for one row) is refused and listed, never guessed.

Errors leave the plaintext in place, retry with backoff (1 h). System health shows "recordings:
migrating n / N (bytes), converted c, one-kind m, failed k, orphans o, last error". Leftover
`.cap-tmp` files are removed at boot as today, before the inventory. The global flag
`tx_state.recordings_format = wtx1` is published only when **no row is `pending` or `failed`**
(failed rows must be retried or deleted by an Owner, audited); then `arhiva/` is removed if empty,
and from then on any plaintext under `transcripts/` is refused by readers and reported. The
protection state of recordings is "protected" only then (and only with the MK outside the volume,
§2).

#### 12.11.6 Idle detection and other mtime users

| Code | Today | Protected volume |
|---|---|---|
| `idlesess._transcript_mtime` | `.out` mtime | the newest of the hub's live `last_output_at` (in memory, includes output not yet committed) and `tx_descriptors.committed_at` of (sid, out); a `pending` legacy sid keeps its file mtime while the plaintext exists; **unknown → `None`** (fail closed: no auto-close) when the recorder is `degraded`, the key is invalid, the writer is not yet adopted after a restart, a checkpoint is behind (pending buffer not empty or a job in flight), the recording is quarantined, or there is no source at all. Absent is never read as idle. The agent-side guards stay. |
| `api._last_output` | hub `last_output_at`, else `.out` mtime | hub, else `committed_at`; same "unknown" cases |
| `purge_archive` | file mtime (reset by `archive_transcript`) | `archived_at` |
| `archive_closed_transcripts` "already archived" | the files are gone | `archived_at IS NOT NULL` |
| `replay.redacted_cast_file` cache | (path, mtime_ns, size) | §12.11.2 key |
| `transcript_stats` | stat-walk | descriptors |

`committed_at` moves only when the `.out` plain_len grows, so a roll, seal, cap or migration does
not look like activity (a migration sets it to the plaintext's mtime, never to now); a restore
keeps the restored values; a cap does not move it. Times are wall-clock: a clock step backwards
makes an idle age negative → treated as "active" (no auto-close), a step forward can close a
session early only by the size of the step, the same as 3.7. No code reads a generation file's
mtime (source-scan test).

#### 12.11.7 INV-14, phase 2 (recordings), and acceptance tests

Text to add to INV-14 when the writers ship:

*On a protected volume every recording is written only as WTX1 generations under its own session
key, and nothing else under `transcripts/` holds its plaintext once it is migrated. A writer uses
exactly one generation at a time, and a generation is never written twice: fresh random gen_id,
reserved, created exclusively, never reopened. One coordinator per session serialises every
checkpoint end to end, and the DB publishes both prefixes and the upstream agent offset in one
isolated transaction that can only extend what is committed. A reader serves only the committed
prefix of an authentic descriptor, reaching each returned byte through an authentic index or a
verified parse; bytes past the watermark are never served; plaintext is refused for any session
that is converted or not in the migration inventory (per session and kind, not only after the
global flag). Authorization, descriptor and file handles are fixed together at one check, and a
revocation stops every open stream at its next chunk and every cache before it serves. A backup
reports only a coherent set: the committed prefixes named by the descriptors of its own DB
snapshot, taken by the same function on every path, with a recording pair included or excluded
as a unit. An erasure is journalled before its key is destroyed and re-applied at every boot
before any reader; removing live access is immediate, the restore of an older copy re-applies it
only with a fresh proof of the newest erasure head, and historical backups keep their copies
until they expire. A restore without that proof serves the restored recordings to nobody but an
Owner in recovery mode, and recovery mode never reopens a known erasure. Only a verified,
identity-checked plaintext file is ever deleted.*

Acceptance tests (each named in the PR; fault injection at every fsync and every transaction):

1. Crash at every row of the recovery table → the stated recovery; boot twice is idempotent.
2. Nonce: a broken writer, a crash and a restore never reuse (RK, kind, gen_id); `O_EXCL`
   collision and UNIQUE collision retry with a new id.
3. Commit atomicity: offset and both descriptors move together (DB failure injected between
   statements); a restart after a crash replays from the committed offset with no duplicate.
4. Readers: bytes past the watermark are never returned, even when they authenticate; a tampered
   interior record outside the read window is caught by `verify`, not by the range read; an index
   for another gen / data_count, a stale index, a length-scan-consistent but tampered prefix are
   refused; budgets refuse with their codes.
5. Each reader of the §12.11.2 table, concurrent with cap, merge, migration, archive, purge and
   erasure: no mixed inodes, `list_epoch` fallback, resume at the exact logical offset, OSC 133
   span, preview, search budgets, redacted replay across record boundaries.
6. Downloads byte-identical to the 3.7 plaintext for the same input (including after cap, roll and
   writer restarts); Range on plaintext offsets, 416, multi-range → 200, `If-Range`.
7. Cap output byte-identical to 3.7's `_maybe_cap` for the same input.
8. Backup: barrier call-site enumeration; descriptors from the VACUUM copy; pins survive request
   cancellation and are released only when the worker ends; copied size == `phys_len`; a corrupt
   recording is excluded and reported; disk full during the copy.
9. Restore: unlisted member, size ≠ `phys_len`, a foreign descriptor, an absent generation, a
   backup without recordings (`absent`), orphans after an apply.
10. Erasure: crash between every step; open download cut at the next record; share and replay
    links dead; journal missing / truncated / forked / foreign → quarantine or refusal; continuity
    with J_v, with J_d, without proof → quarantine; Owner recovery mode access rules and audit.
11. Migration: closed, archived, orphan, lost, live-at-writer-start; disk full; plaintext changed
    while converting; crash after publish (re-verify before unlink); downgrade refused per sid
    once converted and globally after `recordings_format = wtx1`.
12. Markers: a known plaintext marker written into a session is absent, as plaintext, from every
    in-scope artefact — every file under `DATA_DIR` except the DB (phase 1) and the inventoried
    legacy files not yet migrated (listed exceptions), backups, temp spool and restore staging —
    **and** round-trips: reading the recording through the app with the right key returns it, and
    decrypting each artefact with the right key finds it where expected. Absence from compressed
    bytes alone is not accepted as proof.
13. No generation mtime read anywhere; idle detection from hub + `committed_at`; unknown, degraded,
    invalid key, writer not adopted, checkpoint behind → no auto-close; clock stepped back and
    forward.
14. Coordinator: S2 captured after S1 but committing first is impossible; forced out-of-order
    commit is refused by the CAS / monotonic check (no smaller prefix, no older agent offset);
    cancellation of the caller before submit, during append, during fsync, after commit; teardown
    and re-adoption with a job in flight; checkpoint concurrent with cap revalidation and with
    migration of a live session; uncertain `COMMIT` outcome (committed / not committed / unknown)
    resolved from the DB; a burst crossing the 90 % mark and the hard limit in one batch;
    backpressure cap → gap at the recorded position.
15. Readers × revocation: erasure, share revoke, replay-link revoke and role change between
    authorization and fd open (snapshot refused and fds closed), during a stream (cut at the next
    chunk, max delay measured), with a cached and a just-computed redacted response (never
    served); Owner recovery cannot open a tombstoned, corrupt or absent recording; public replay
    routes do not accept the authenticated download's authorization; budgets per route and in
    aggregate (many small generations); Range 416 with `Content-Range`, corruption after headers
    → abort.
16. Backup: in-app, scheduled, cloud, safety copy, `hostops backup --live` (through the gateway,
    refused when the socket is not reachable) and with the app stopped; include / exclude as a
    pair (a corrupt `.cast` after a good `.out`: nothing of the pair emitted; a mismatch during
    emission → container rebuilt with a new CK); corruption vs EIO / ENOSPC / DB / keyring /
    journal faults (only corruption excludes); cancellation before submit, during copy, after
    emission; legacy plaintext pinned against a concurrent migration unlink; manifest v1 with
    plaintext transcripts, v2 with zero recordings, one kind only, `not-requested`.
17. Erasure freshness: erase after stage and before apply (re-applied); uploads completing out of
    order; a destination rolled back to an older object; two divergent authentic sources; one
    destination offline out of several (no proof → quarantine); incomplete journal tail beyond and
    at the committed head; journal at the cap; fsync of the journal uncertain.
18. Migration: inventory with one kind only, orphan, failed; file replaced by another inode
    between read and unlink (not deleted, renamed back); crash between the two unlinks of a pair,
    and after `unlinkat` before the row update; plaintext reappearing for a converted sid whose
    descriptor was removed (refused); global flag withheld while a row is `pending` or `failed`.
19. Performance gate on every supported platform: slow fsync (injected latency) and a large
    `VACUUM INTO` while sessions stream: loop latency, backlog, backpressure gaps, barrier hold
    time.

#### 12.11.8 Owner decisions (2026-11-24) and the original questions

Decided by the owner on 2026-11-24, each the recommended default below: **Q1** erasure = only an
explicit Owner action with a fresh factor (retention purge writes no tombstone); **Q2** an erasure is
done locally at once and shown as "not yet attested off-host" with a System health warning until the
upload succeeds; **Q3** a backup excludes a recording that fails its integrity check and raises an
alarm naming it; **Q5** a live session whose recording writes fail keeps running, marked "recording
degraded", with an alarm and an audit entry (availability over strict compliance, by choice); **Q4**
the recommended default stands (Owners only, every read audited, released one recording at a time). Also
confirmed on 2026-11-24: a restore without proof of erasure continuity (volume journal gone and any
configured destination unreachable) **quarantines** the restored recordings until proven (Owner
recovery mode excepted); a host live backup whose gateway control socket does not answer is
**refused with an alarm** (never an uncoordinated copy, never an automatic stop of the app).
Accepted as written: the erasure journal cap refuses new erasures until compaction exists; failed
migrations block the global "fully migrated" flag; a role/permission change pauses open streams
for a re-check.

Decided by the owner on 2026-11-26:

- **Owner recovery of a `journal:*` quarantine (strict).** The recovery route
  (`POST /api/sessions/{sid}/recovery`) also opens a recording quarantined as `journal:<diag>`, on
  these terms only: one recording at a time; Owner @ all with `backups.manage`; a real fresh factor;
  the typed confirmation is the first 8 characters of the session id, a space, and the diagnosis
  word System health shows for the journal (`crypto.erasure`, "The erasure journal is damaged
  (<diag>)"), e.g. `0cc7a3af rollback`; the route refuses (`409 transcript.journalNotDiagnosed`)
  unless that diagnosis is recorded at this boot and is the recording's only quarantine reason (a
  repaired journal, another diagnosis or a mix with `continuity` → refused); audited, security
  e-mail. A sid in the tombstone set (the authentic part of the damaged journal) answers `404`, and
  a sid whose RK is gone (an erasure committed in the database) answers `409
  transcript.recoveryNoKey`: there is nothing left to decrypt. A journal-recovered recording is
  never released to normal access (`409 transcript.releaseJournal`); the audited recovery read is
  its only access, and re-quarantine is allowed.
- **Retiring a mandatory destination that is gone (audited Owner override).**
  `POST /api/recordings/continuity/destinations/{dest_id}/retire`: Owner @ all with
  `backups.manage`, a real fresh factor, the destination name typed exactly; audited, security
  e-mail. It removes the destination from the continuity marker's `required` set (R-M2); the
  quarantine stays, and the route then runs one `try_prove`, which lifts it when the remaining
  destinations meet the threshold. A destination that is still configured is refused (`409
  transcript.destinationConfigured`), reachable or not: `try_prove` requires every configured
  destination anyway, so retiring it would change nothing (remove it from the backup settings
  first). The destination's known head is kept: a proof must still reach the highest head it was
  known to hold, so retiring it never forgets an erasure it was known to have — including the
  volume proof of a later restore (R2-M2: J_v proves only when it reaches every kept head). The
  configured destination is checked again inside the marker's transaction, and an `audit_log` row
  (actor, IP, destination, its known head, the threshold) is written in that same transaction
  (R2-M1), so a retirement is never durable without its audit trail; the security e-mail and the
  request's own audit row follow separately.

| # | Question | Recommended default |
|---|---|---|
| Q1 | Which operations are erasures in 3.8.0? | Only an explicit "Erase recording" (per session and per host), Owner-level with a fresh factor; archive and retention purge stay non-journalled. |
| Q2 | Is an erasure "done" before its head is attested off-host? | Yes, done locally, reported `attested: false` with a System health warning until uploaded; with no destination configured, the UI says it survives restores on this volume only. |
| Q3 | A backup meets a corrupt recording. | Exclude that recording, list it in the manifest, alarm; do not fail the whole backup. |
| Q4 | Owner recovery mode access. | Owners only, per-read audit, released per recording by an explicit Owner action. |
| Q5 | Disk full / repeated write errors on a live session. | Keep the terminal running with the recording `degraded` (gap-marked, alarmed), as an unrecorded terminal is better than a dead one on a full disk; the stricter alternative is to lock the session's input until recording resumes. |

#### 12.11.9 Review (2026-11-24) → resolution

Independent design review of §12.11 (static, no code). Each finding and where it is now resolved.
Owner decisions (§12.11.8) unchanged; M5 tightened their wording in §12.11.4, not their substance.

| Finding | Resolution |
|---|---|
| H1 checkpoint not serialised end to end; S2 can commit before S1; autocommit helpers; uncertain commit; stale compactor; roll overrun | §12.11.1 "Per-session coordinator" (one queue per sid, lease held capture → fsync → commit, buffer swap, shielded jobs), "Isolated transaction" (own connection, CAS on version + writer token, monotonic prefix and agent offset, typed cap/merge), "A checkpoint that loses", "Uncertain outcome"; hot path step 2 (hard-limit reservation per record); Cap step 4 (revalidation); tests §12.11.7 #14 |
| H2 per-pair exclusion impossible while streaming; host live backup not under the barrier | §12.11.3 "One snapshot function, every path" (control socket for `hostops backup --live`, boot lock offline, refusal otherwise), snapshot steps 1–4 (legacy fds pinned, ownership at submit, verify pass then emit pass, rebuild with new CK, corruption ≠ fault), manifest v2 states; test #16 |
| H3 authentic but stale erasure head; stage/apply window | §12.11.4 journal format, attestation (immutable per-head objects, per-destination read-back), "Freshness" (newest authentic head wins, rollback detection, all destinations or J_v), "Continuity at restore" (reconcile again before apply and before lifting quarantine); §12.11.3 *Apply*; test #17 |
| H4 no common linearisation point for revocation and open; caches and streams after revoke | §12.11.2 `open(…, access)`, "Revocation and the linearisation point", "Check points while serving" (bound restated in "What a revocation stops", recheck R-M3), "Caches"; Owner recovery limited to the continuity quarantine (§12.11.4); test #15 |
| H5 unlink does not prove identity; partial unlink; global marker too coarse | §12.11.0 `tx_migration` and WTD1 `converted` flag; §12.11.5 inventory, identity-checked unlink (`renameat2` + `fstatat` + `unlinkat` on the dir fd), crash rules, global flag only with no `pending`/`failed`; §12.11.2 per-sid downgrade refusal; test #18 |
| M1 ledger may unlink a pre-existing file; ambiguous pending; no epoch in WTD1 | §12.11.0 `tx_files` states + inode, ledger compaction, keyring epoch binding; §12.11.1 reservation (`collision`), recovery table rows |
| M2 manifest v2 and WTJ1 under-specified | §12.11.3 manifest (states, journal member, allowlist, binding, v1 legacy); §12.11.4 journal (endianness, kinds, MAC domain, cap, committed head, incomplete tail) |
| M3 reader routes, budgets, Range, ETag, rolling verify, one-kind pairs | §12.11.2 reader table (attach/resync, link creation and lookup, public replay text/cast), budgets table (aggregate, fds, cancel, verify cursor), Range/416/headers, ETag with watermark, "one kind only" |
| M4 sync I/O on the loop, VACUUM backlog, incomplete mutation list, degraded gap rules | §12.11.1 hot path (append off the loop), "Backpressure", degraded rules; §12.11.3 exhaustive mutation list, VACUUM budget; §12.11.4 journal fsync exception; test #19 |
| M5 retention vs restore, "release all", key-destruction wording, per-host erasure | §12.11.4 retention table, "What key destroyed means", per-host erasure, Owner recovery (per recording, fresh factor) |
| M6 last committed output is not proof of idleness | §12.11.6 table and clock rules; test #13 |
| L1 normative clarifications | §12.11 intro (pointers stay "in review"), §12.11.0 (256 vs 4096), §12.11.1 `recovered` and zero-DATA generation |
| Recheck (ee2068b) R-H1 PR5/PR6 split leaves existing volumes and restore uncovered | §12.11 intro "PR5/PR6 boundary": `WEBTERM_TX_RECORDINGS` off by default and set only by test gates; off = 3.7 behaviour for recordings and their backup; on = boot refuses a protected volume until PR6's migration, erasure journal and quarantine report ready (test-fixture volumes excepted, guarded); PR5 never claims erasure continuity (`erasure: not-tracked`), refuses WTX1/WTJ1 archives outside tests |
| Recheck (ee2068b) R-H2 recorder fate after worker loss / overflow during a commit / restart | §12.11.1 "Backpressure" (per-sid + process cap, no rewind while a job is in flight, resume from the re-read commit, one gap marker with position and size, `degraded` per Q5) and "Supervision, worker loss and restart" (supervisor, futures always resolved, fds/lease released after real I/O end, re-adoption from DB only, no second append, exactly-once-or-marked guarantee); test #19 extended |
| Recheck (ee2068b) R-H3 expiry and the commit→bump window for open streams | §12.11.2 "Expiry" (`not_after` from bindings, share/replay links, login session, step-up window; checked at the same points plus a timer for stalled transports), "Commit/bump fence" (bump before commit + fence, re-check after, fresh `access`; out-of-process writers via `tx_state.access_gen` poll) |
| Recheck (ee2068b) R-M3 the "~128 KiB" bound did not follow | §12.11.2 "What a revocation stops": (1) no unit authorized after the linearisation point, at most one already-checked chunk ≤ 64 KiB or one capped single-shot body; (2) bytes already in the transport are not recallable and not bounded by this design; all bodies > 64 KiB streamed |
| Recheck (ee2068b) R-M1 live backup socket protocol | §12.11.3 "Control socket protocol": creation on a checked dir fd, peer check, versioned framing with allowlisted ops (`snapshot.start` / `read` / `release`), full verification before any byte is offered, timeouts, hold limits, concurrency cap, release on disconnect, consumer temp-then-rename |
| Recheck (ee2068b) R-H4, R-M2, R-M4, R-M5, M6 | not addressed here: R-H4 (WTJ1 freshness authority) and R-M5 (durable unlink identity) are PR6 gates; R-M2 (output frontier for other destinations, WTS v2 cardinality) and R-M4 (WTJ1 crash/epoch reconciliation) stay open before activation; M6 residual unchanged |


#### 12.11.10 Implementation notes (PR5a, txstore)

Recorded from the PR5a implementation and revised after its review (2026-11-24):

- `tx_descriptors.list_epoch` is an unauthenticated column: a hint for resume / OSC 133 offset
  consistency only. Routes must never use it as proof of authorization or integrity, and re-check
  the committed bounds when they resync.
- WTD1's former reserved u16 is `flags` (`FLAG_CONVERTED = 1`, unknown bits refused, `ver` stays 1;
  flags 0 keeps the v1 bytes). A WTD1 vector with `flags = converted` must be added to the appendix
  before any interoperability.
- `txformat.RecordCursor` is the public checked parse-from-entry API used by readers and `verify`
  (type, seq, tag, watermark on seq). Every parse reads through a reader clamped to the
  generation's committed `phys_len`, and the request budget is charged for physical bytes before
  each read, so no byte past the committed prefix is ever read.
- An RK-binding failure (`rk-mismatch`, `bad-rk-envelope`) is reported as `keyError`, and recovery
  skips all ledger clean-up for a sid whose descriptor cannot be authenticated.
- Publication unit (§12.11.1): a checkpoint whose publication fails is not lost. The bytes stay in
  the writers and the next publication carries everything the writers hold beyond the committed
  prefix (both kinds), together with the agent position of the last appended capture. If that
  publication fails again at a `resume`, the generations are abandoned (published live →
  `recovered` at its committed counts, unpublished → retired), and the offset never covers bytes
  that are not published. An uncertain COMMIT is resolved by re-reading the descriptors, the agent
  position and the ledger rows in one read transaction.
- **Admission (the contract the PR5b hub must follow; rechecks 059f21a R-H2, 5053fbd RC-H2,
  RC-M2 and 1824838 R2-H1, R2-M2).** Two positions exist per sid: the **received** position (`Recorder.received`: the end
  of everything offered in the current epoch, admitted or counted lost) and the **committed**
  position (`agent_committed`, `sessions.agent_epoch/agent_offset`, published together with the
  bytes it covers). The hub follows these rules:
  - *One call per agent chunk:* `feed(out, cast, at=(epoch, offset), agent_bytes=n)`. `at` and
    `cast` are mandatory, `n > 0` (default `len(out)`), and at least one representation is
    non-empty. The call admits the `.out` bytes and the `.cast` event together, or neither. An
    explicitly empty `cast` means the format omits that event: the offset still moves with `.out`
    and is committed with it. `.cast`-only events (the header, resizes) use
    `feed_cast_only(cast, at=received)`: they never move the offset and keep their call order
    relative to the chunks.
  - *Preconditions for `at`:* the epoch must be the recorder's (a new epoch goes through
    `change_epoch` first), and the offset must be exactly `received`. During an overflow, a chunk
    lying entirely below `received` is a re-offer: it returns `False` and is not counted again.
    Any other mismatch (a hole, a partial overlap, a duplicate outside an overflow, another epoch)
    raises `TxStoreError("position")` before anything is admitted or counted. Malformed input
    raises `badInput`. Both are hub bugs and retryable: nothing changed, and the hub resends from
    its ring at `received`.
  - *`False` is final for those bytes, and `ingress()` says why.* `overflow`: each refused
    upstream byte is counted once, keyed by its position; per-kind counts are real recorder bytes,
    never synthetic marker bytes. The hub calls `resume()`, which returns C = the committed cursor,
    re-attaches the agent from C, and replays what the ring still has. `closing` (counted in
    `rejected`) and a stopped recorder (`lost`/`replaced`/`closed`, counted in `refused`) stop
    ingress at once. After `close()` or a re-adoption, no later chunk reaches the recorder; the
    hub feeds the re-adopted recorder from its committed position.
  - *Four outcomes, never mixed.* (1) **Offer refused, retryable:** `TxStoreError` `position`,
    `busy` or `badInput` from `feed` / `feed_cast_only` / `skip_to` / `change_epoch` / `resume`.
    Nothing was admitted, counted or moved; the hub re-reads `received` and offers again. (2)
    **Interval replayable later:** `feed` returned `False` with `ingress() == "overflow"`. The
    bytes are counted in `loss` (keyed by position) but the agent ring may still have them:
    after `resume()` the hub replays from C, and `resume()` resets the count. (3) **Terminal loss:**
    the ring no longer has [C, replay_start) (a skip), the old epoch's uncovered bytes at a cut, or
    what is left unrecorded at close. Each becomes ONE marker with a `tx_gaps` row; a marker that
    cannot be published is `transcript.gapUnrecorded` and a row with `published_at` NULL. Refused
    `.cast`-only events are terminal at once (they are not in the ring). (4) **Marker accepted:**
    only a resolved `skip_to` future, a resolved `change_epoch` future or a resolved `close()`
    means the marker, its row and the cursor are committed.
  - *Attach answers:* with `replay_start` == C there is nothing to do. With `replay_start` > C
    in the same epoch (the ring lost the prefix), the hub calls `skip_to(epoch, replay_start,
    reason)`. It is a dedicated job carrying the operation's identity (a random op nonce and its
    `gap_id`) and the interval [C, replay_start). Until it commits, `received` is `replay_start`
    and any offer at or after it answers `busy` (below it: `position`), so nothing can overflow
    and drop the marker. The marker, its `tx_gaps` row and the new cursor are published in one
    transaction, and the future resolves only when the committed state holds exactly that row and
    `(epoch, replay_start)`. Otherwise it fails explicitly: `skip-refused` (the cursor moved
    before the capture, e.g. an earlier checkpoint hit a write fault: nothing counted for the
    interval), `skipNotPublished` (the write or the publication failed: the bytes admitted before
    the skip count as loss, the interval and the synthetic marker bytes do not, and the recorder
    is in overflow at the skip's start), or re-adoption (`RecorderLost`, e.g. a refused or unknown
    commit). After a failure the hub calls `resume()`, re-attaches from C and skips again; the
    next skip covers the interval. A second `skip_to`, a `resume` or a `change_epoch` while a
    skip is pending answers `busy`; `close()` is queued after it. A crash before the commit leaves
    C, and the re-attach skips again, once. A crash after it leaves `replay_start`, and the
    re-attach is a no-op. With `replay_start` < C the hub trims the overlap and feeds from C
    (`skip_to` refuses it). A source without a ring (or a sid recorded with `track_agent=False`)
    works the same way within one recorder: after an overflow, `resume()` and then `skip_to` to the
    source position the hub reached; that is a terminal loss, made visible by the marker. Such a
    sid has **no durable agent offset** (`sessions.agent_offset` is not published): a restarted or
    re-adopted recorder starts at `(None, 0)`, and the hub feeds the source's live position from
    there; nothing is replayed after a restart.
  - *Same-epoch reattach (RC-H1):* `change_epoch(e)` with `e` equal to the current epoch is a
    no-op: no cut and no offset reset. While a switch is pending (R2-M2), `change_epoch` to the
    same target returns that switch's future (it resolves at the committed `(e, 0)`, never with
    the old position), and to any other target it answers `busy`: the adaptor serializes epoch
    transitions and never treats a no-op as the completion of a pending cut. The publication transaction and the uncertain-COMMIT
    resolver accept an offset reset to 0 only when the epoch value actually changes. The hub
    trims the replayed overlap.
  - *Effects outside the recorder:* a refusal, an overflow or a skip changes only the
    recording. Browser delivery and the OSC 133 scanner work on the live stream and are not held
    back by the recorder. When a skip marker or an epoch-cut marker is published, the hub resets
    its OSC 133 prompt cache for the recording (`osc.gap()`, as 3.7 does for a transcript gap), and
    a resync of the recording reads the committed bounds again, never `received`. The hub resets
    the OSC cache and emits its own audit of a gap only once the operation's future resolved; the
    `transcript.gap` alarm comes from the commit itself.
  - *Uncertain COMMIT (obligations):* the recorder re-reads the descriptors, the cursor, the
    ledger and the `tx_gaps` rows (interval, nonce and marker positions). If the outcome is not
    exactly "committed" or "not committed", the sid is re-adopted and the operation's future fails
    with `RecorderLost`. The hub then treats the gap as unknown: it re-reads `tx_gaps` and the
    committed bounds of the re-adopted recorder before any audit entry or OSC reset, does not
    re-write the `.cast` header when the committed `.cast` is non-empty, and re-sends the current
    size as a `.cast`-only resize at the re-adopted C.
  - *Cast header and time:* the hub writes the asciicast header once, as the first `.cast`-only
    event of a sid whose committed `.cast` is empty. A re-adopted recorder with a committed
    `.cast` never writes it again. Event times are seconds since the header timestamp, from the
    hub's clock, and replayed chunks carry their replay time. A gap's `.cast` event carries the
    time of the skip or cut. Resizes refused in an overflow are not in the agent ring, so they are
    lost; after `resume()` the hub re-sends the current size as a `.cast`-only resize at C.
- Epoch change and close are cuts taken synchronously at the call. Bytes admitted before
  `change_epoch(e)` are held for the old epoch **outside the overflow path**: an overflow of `e`
  drops only `e`'s pending bytes, never the held segment (recheck R-H1). The switch commits only
  after the held bytes are published, or after ONE durable `GAP_MARKER` for exactly the old-epoch
  upstream bytes that are not covered by published bytes (an overflow before the cut, a failed
  write or publication of the segment) has been published, then alarmed (`transcript.gap`). If
  even that marker cannot be published, the loss is alarmed with its size
  (`transcript.gapUnrecorded`) and the sid is re-adopted from the DB. Bytes admitted after the
  call count from offset 0 of `e` and are published only after the switch has committed; a write
  fault on the old segment does not discard them. The switch goes through the same CAS'd
  transaction even with no descriptor. A `resume` already queued before the cut keeps the held
  segment and resumes in `e`. `close()` stops ingress at the call: later bytes are refused
  (`rejected`), and everything accepted before is drained (a failed drain is published or
  abandoned). Whatever was not recorded (an overflow still open, abandoned bytes) becomes one
  `GAP_MARKER` at the end. That owed marker and its size survive a failed close: the retry
  publishes it once, with the same total.
- A gap is written as 3.7's `GAP_MARKER` bytes plus a `.cast` gap event. Its marker bytes are
  synthetic and never count as loss. Each published marker is a `Gap` in `gaps` (`.out` and
  `.cast` positions, upstream start and size, per-kind real bytes when known, epoch, reason
  `skip:<why> | epoch-cut | close`) and a row in `tx_gaps` (sid, `gap_id`, epoch, upstream
  interval, reason, `op_nonce`, positions, `published_at`). The row is written in the same
  transaction as the marker bytes, so the marker ↔ epoch ↔ interval association survives a
  crash, for example after a cut marker is published and before the switch commits. The
  `transcript.gap` alarm (audit) names the `gap_id`. **Identity (R2-M1):** `gap_id` =
  SHA-256 over the canonical JSON `["wtgap2", sid, epoch, upstream_start, upstream_size,
  op_nonce]` (first 32 hex), where `op_nonce` is random per operation (one skip, one cut, one
  close) and stored with the row. It does not depend on the display reason or on the logical
  `.out` / `.cast` projection, so a retry of the same operation keeps its id, and two operations
  or two intervals never share one. The stored `out_pos` / `cast_pos` are **historical**: the
  logical positions at publication; a later cap or merge does not rewrite them. A second
  publication of an id that is already published is refused (`gap-dup`). A row with
  `published_at` NULL is completed only by the same operation (same epoch, interval and nonce);
  anything else is `gap-conflict`. Either refusal, in a skip, a cut, a close or a generic
  checkpoint, re-adopts the sid (never a running recorder with a dirty batch). The
  uncertain-COMMIT resolver compares the interval, the nonce and the marker positions. Retention:
  `tx_gaps` rows are kept as long as the sid's recording exists and are deleted with it by
  erasure / purge (PR6). A marker that cannot be published is alarmed as `transcript.gapUnrecorded`
  with its id, and the alarm says that re-adoption does not repair the loss. It is kept, best
  effort, as a row with `published_at` NULL.
- `resume` re-reads the descriptors and the agent position in one read transaction and adopts them
  only if they are exactly what this recorder last committed; anything moved independently (for
  example after a CAS refusal) re-adopts the sid. An uncertain COMMIT compares the descriptors
  (blob, version, and `list_epoch` for cap / merge), the agent position and the ledger rows with
  their identity (sid, kind, inode); a re-read that itself fails is "unknown" and re-adopts.
- `quarantined` does not encode its reason, so it is refused for everyone. Owner recovery opens only
  `status = recovery`, and only with an `Access` issued by the Store for the recovery route.
  Re-authorization and cached responses are bound to the same sid, principal and route. Raw and
  redacted responses never share a cache entry.
- Snapshot fds are refcounted: a close is logical, and the fds are closed by the last reader
  thread (opening the fds counts as a reader). Admission (slots, fds) is reserved before any fd is
  opened, and a snapshot is registered before its fds are opened, so `Store.close()` reaches one
  still being built; it is re-checked synchronously before it is returned. `shutdown()` returns
  the sids whose worker it had to abandon (empty = clean); a non-empty result means the Store must
  not be reused.
- Test gate (recheck R-M3): the test-volume marker binds the DB file and the transcripts dir
  (dev, ino, path). Both live in one private (0700, ours) harness dir under the system temp dir;
  a transcripts dir elsewhere, or a replaced one, is refused, and the identity actually opened
  (the directory fd, the DB re-stat after connecting) must match the marker.
  `create_test_volume` refuses unless it can prove `users` / `hosts` absent or empty. A legacy `PlainSnapshot`
  re-checks the fd's identity (regular, one link, dev, ino, size, mtime) before every read, and
  its inventory name must be exactly `<sid>.<kind>`.
- `verify` has a hard per-pass budget on physical bytes. A generation larger than one pass is
  reported `limitExceeded` (the report is not `ok`). Its resumable cursor is per generation.
- Retire uses `fstatat` + `unlinkat` on the directory fd. That holds only under the exclusivity of
  the coordinated actors (lease, pins), with no anti-TOCTOU promise against an external
  replacement. The `renameat2` scheme stays for PR6 migration.

- **PR5b wiring (`gateway/app/txhub.py`).** Active only when the flag is on **and** boot opened a
  Store (test gate + test volume); otherwise every call site keeps the 3.7 code. Boot
  (`txhub.boot`, after `db.connect`, before reconcile): a `test_volume` marker outside a test gate,
  or encrypted rows / generation files with the flag off, refuse the boot; the flag on without a
  protected keyring or on a volume the Store refuses also refuses it. The hub adapter
  (`txhub.Recording`) follows the Admission contract above with one documented simplification:
  after an overflow it calls `resume()` and then `skip_to` the hub's live position (one marker for
  everything dropped); it does **not** re-attach the agent to replay the ring to the recorder only.
  Ringless sources (SSH, telnet, serial, telnet-over-agent) use `track_agent=False` and a virtual
  offset counted by the adapter. Routes build their `Access` from their own authorization re-run
  after `txhub.snapshot()` (cookie → fresh grants → `recording.view` → step-up; replay links: the
  link row via `_replay_row`); `not_after` = the earliest of the web session's absolute and idle
  expiry, a time-bound binding, the step-up window on a 2FA host, the link's expiry. Fences
  (`revoking`) wrap: live-share revoke, replay-link deletion (every path through
  `shares.delete_replay_links`), session kill / delete, host purge, logout; `authz.bump_epoch`
  bumps the global counter synchronously **after** its caller's commit (role, binding, account
  changes are not fenced before their commit yet). `python3 -m app.admin` access changes run in
  one `db.transaction()` that also increments `tx_state.access_gen`; the gateway polls it every
  second (two failed polls also bump). Downloads have no ETag yet, so `If-Range` always serves the
  full body; a 206 is sent with `Content-Encoding: identity`. The redacted replay is computed on
  the whole decrypted `.cast` (exactly 3.7's `redact_cast`), cached per §12.11.2 "Caches", and
  emitted in 64 KiB chunks, each checked. Not yet: the per-stream `not_after` timer for a stalled
  transport (checks run per chunk only), System health surfacing of `Store.alarms` (logged only).
- **Authorization until emission (the contract for every recording reader; PR5b review H1, H2).**
  A reader's authorization holds until the moment a byte derived from the recording is handed to
  the transport, not only while it is read. Every reader follows the same four rules, implemented
  by `txhub.authorizer` + `txhub.Grant`:
  1. *Own decision, counters first.* The `Access` comes from the reader's own decision, re-run
     from its own credential and scope (cookie, share token, replay-link token), with the
     revocation counters captured **before** the decision (`txhub.snapshot()`). If a counter moved
     during the decision it is re-run once, then refused. Its `not_after` is the earliest deadline
     the decision used.
  2. *Checked before emission.* Immediately before the response, and before each emitted part of
     it, `Grant.before_emit()` checks the latest `Access` (counters, fences, `not_after`); when it
     returns True the bytes are handed over with nothing awaited in between. A sid revocation is
     final: what was read under one sid epoch is never emitted under the next, even if the decision
     would pass again. A global change or a passed deadline re-runs the decision (new counters,
     same sid epoch) and checks again; a refusal emits nothing.
  3. *Accumulated plaintext is dropped on refusal.* An in-memory body (text view, preview, the
     cached redacted replay, the replay text view) is checked before the status line (a refusal is
     a clean error) and then emitted in `STREAM_CHUNK` pieces, each checked (`txhub.emit_chunks`;
     a refusal cuts the body). The text conversion runs in a worker, so the check after it matters.
     These responses carry `Cache-Control: no-store`.
  4. *No reader without a decision.* A reader with no decision (`decide` None) reads nothing.
  Readers: download (`.out`/`.cast`, Range), text view, preview, public replay (`.cast`, text),
  search, and the WebSocket history reads below.
- **WebSocket history reads (H1).** Attach (`ws-attach`), resync (`ws-resync`) and the unlock of
  a closed 2FA session (`ws-unlock`) are each one read under the connection's own decision
  (`api._ws_user_decider`, `api._ws_guest_decider`, kept on the `BrowserClient` as `tx_decide`):
  - browser: the web session still valid (`session_valid`, no slide), the account's **current**
    access to the sid (`rw`/`ro` on a live connection, `replay` on a closed one, the same rule as
    the socket's `_revalidate`), and, on a closed session of a 2FA host, an open step-up window.
    Deadline: the web session's absolute and idle expiry, the earliest time-bound binding, that
    window.
  - share guest: the share token still valid for this live sid; deadline: the link's expiry.
  - On a live hub the 2FA gate is the hub/client lock (the guest's verified-operator rule
    included), re-checked synchronously right before the send, as in 3.7.
  The history is one frame (tmux history block + recording tail, ≤ the replay window). The
  *continuous re-check* of the history stream is therefore: the decision re-run per read, counters
  first; `before_emit()` after the read; and a synchronous gate (`BrowserClient.send_bytes(gate=)`)
  evaluated **after** the socket's send lock is taken (the lock and `Grant.emit_ok()`), so a
  revocation that lands while the frame waits for the lock still stops it. A refused resync sends
  an empty frame (the client resets with no history) and drops the queued live bytes, like a lost
  cutoff; a refused attach sends an empty replay and no OSC 133 span. The tmux history block is
  gated by the same decision. The live stream after the history is not a recording read: it keeps
  the 3.7 socket re-validation (`_revalidate`, `WS_REVALIDATE_SECS`, authz wake) and the hub locks.
- **Search (H2).** The route re-validates the cookie and re-reads the grants after the snapshot,
  filters hosts as in 3.7, and gives each sid's `Access` the earliest of the web session /
  binding deadline and, on a 2FA host, its step-up window. `txhub.search_emit` runs synchronously
  at the end of the route and again inside the response body (after any middleware): a moved
  global counter, a pending global fence or the caller's own deadline re-runs the whole search
  once (then 503 `transcript.busy`; in the body: an empty result); a result whose content was read
  under an `Access` that no longer holds loses its snippet and count, and disappears when it
  matched only through that content. An automation token still gets metadata only.
  *Visibility (recheck R-M1)* is checked separately from content: at both emission points each
  result on a 2FA host is kept only while the caller's step-up window for that host is still
  open (`security` window record read synchronously, so an explicit close counts as well as the
  expiry); otherwise the whole result goes (id, title, note, host), even when it matched on
  metadata alone.
- **Replay links (M1).** The decision behind a public replay read is the link row plus the
  issuer's current rights (`_replay_row`); its deadline is the earliest of the link's expiry and
  the issuer's earliest time-bound binding (the same grants the decision used), so an open stream
  re-authorizes when the issuer's binding ends instead of at the link's expiry.
- **Finalize accounting (M2).** `Recording._finalize` drains under one deadline
  (`SHUTDOWN_SECS`), passing through as many epoch switches, skips and resumes as it needs, then
  closes the recorder. What the adapter's backlog still holds is accounted, never dropped
  silently. The adapter hands the backlog's extents to `Recorder.close(held=[(epoch, offset,
  n)…])` and the recorder's **worker** splits them once every job queued before the close has run
  (recheck R-M2: a skip or epoch switch that commits late has already moved `received`, so its
  hole is not counted twice nor charged to another epoch): bytes of the current epoch past
  `received` (holes included) join the close `GAP_MARKER` and its `tx_gaps` row (counted once per
  recorder across close retries), the rest comes back as the result's `unrecorded`. The adapter
  empties the backlog **only on a confirmed result** (a dict with `unoffered` / `unrecorded`): a
  recorder replaced before the job runs raises `RecorderLost` (it used to return `None`, which
  the adapter read as success); that, a timeout, a malformed result or a lost recorder not
  re-adopted leave every held byte reported as `transcript.gapUnrecorded` with its size, as do
  bytes of another epoch and bytes without a position. `close_report` keeps the numbers. The backlog is capped in bytes (8 MiB) **and** in entries
  (`BACKLOG_MAX_ITEMS`): at the entry cap, a new item of the same epoch extends the last entry
  into a placeholder up to its end; anything else is counted without an entry.
- **Revocation counters (M3).** The `access_gen` baseline is read at boot before serving and
  before the poller starts; any later first read (the baseline failed, a Store installed without
  boot) bumps the global counter. Bulk share revocation fences and updates the **same fixed set**
  of rows, identified by `(id, share_token)` **and** the account criterion (`UPDATE … WHERE (id,
  share_token) IN (VALUES …) AND <criterion> RETURNING id`, recheck R-M3): a link replaced
  meanwhile (another token, possibly another account's) is not touched by that pass, and is taken
  by the next one only if it still matches the criterion. Shares that appear meanwhile are taken
  by up to two more fenced passes, then by a global fence over the predicate, also with
  `RETURNING`. Guests are disconnected by the sids the UPDATEs **returned** (every guest of such a
  sid), plus, on a sid whose link was replaced concurrently, the guests that joined with the token
  seen by the sweep (`hub.revoke_shares(token_hashes=)`; the new link's guests stay). A guest
  joining while a revocation runs is caught at the join: `shared_ws` captures the counters before
  its token lookup and, if the sid's counter moved, reads the token again and joins only when it
  is still valid and the counter did not move again (`_guest_admit_ok`; the join itself is
  synchronous with that last check), so a revocation either refuses the guest or commits after
  the join, when its `revoke_shares` sees it. Replay-link deletion takes the ids and the sids from
  one read.
- **Access changes are fenced before their commit (before activation).** Role, binding, account
  and SSO-mapping writes, and a host update that can move its visibility, run inside
  `authz.access_change()` (taken together with `authz.bindings_lock`): bump + global fence before
  the commit, bump again after it, the same pattern as a share revocation, so no chunk passes
  between the commit and the bump. The grant cache is cleared **before** the fence drops (even on
  an error), so a reader released by it re-decides from the database even when the caller's own
  `authz.bump_epoch()` comes later. Covered: account create / delete / disable / enable, SSO
  bindings dropped when a local password is set, binding add / remove / expiry change, the expired
  binding sweep (only when it deletes something), custom role create / edit / delete, SSO group
  mapping add / delete, the config-driven mapping apply, the per-account SSO / SCIM role sync,
  host purge, and a host PATCH that moves folder / tags / `via_host_id` / connection type. With
  the flag off no fence is registered and `access_change()` does nothing (3.7 identical).
- **Cross-process writers: what the poll does and does not bound.** The admin CLI and any other
  process stamp `tx_state.access_gen` in the transaction of their change; they cannot reach the
  gateway's fences. The gateway learns the change at the first `poll_once` that reads the new
  value: one read every `POLL_SECS` (1 s) **plus the time that read takes**. The interval is a
  cadence, not a deadline: a poll blocked on the database (a long write elsewhere holding the
  file) delays the bump for as long as it is blocked. A failed read is retried at the next tick;
  two failed reads in a row bump the counter blind (fail closed), so a failing channel bounds the
  window at about two intervals plus the failed reads' own durations. Between the CLI's COMMIT
  and the observing poll, readers keep emitting under their earlier decision: up to that window
  of already-authorized units (one chunk ≤ 64 KiB per HTTP stream per check; one history frame
  per WebSocket read). Still open before activation: an operation-level deadline for this channel
  (a watchdog that bumps when no poll completed within its bound), the per-stream timer for a
  stalled transport, and alarm visibility.
- **Inventory of mixed formats (boot, backup).** One definition: `keys.find_reserved` /
  `find_reserved_through_link` (the `.wt*` / `.wtx` / `.wtd` / `.idx` namespace under
  `transcripts/` and one level of subdirectories such as `arhiva/`; a `transcripts` symlink is
  followed once; an unreadable directory counts as found). The flag-off boot refuses when any
  `session_keys` / `tx_descriptors` / `tx_files` / `tx_gaps` row exists or that scan finds a file
  (`txhub.recording_files_present`, top-level key artefacts ignored). A legacy backup is taken
  only by a booted flag-off gateway (so the inventory above already held) and only when
  `backup.volume_kind()` is `legacy`, which runs the same scan. 3.8 restore staging
  (`restore-pending.*`) is applied or refused by the backup code before this check. PR6 must still
  extend the inventory to the migration and erasure artefacts before the gate is removed.
- **Flag-off differences from 3.7.** With `WEBTERM_TX_RECORDINGS` off, recordings, readers, the
  hub and search are 3.7 code byte for byte. The remaining differences are deliberate and
  harmless:
  - *Schema:* the `tx_*` / `session_keys` tables exist (additive `CREATE TABLE IF NOT EXISTS`);
    3.7 ignores them.
  - *Boot inventory:* after the schema step and the transcript temp clean-up, the boot reads
    those tables and scans `transcripts/` (above) and refuses to serve when it finds an encrypted
    recording. This is a refusal to serve, not a write-free preflight: the schema and the clean-up
    have run by then (both are what 3.7 runs too). Without it a flag-off build would read
    encrypted recordings as absent.
  - *Admin CLI:* the access-changing commands (`passwd`, `disable-2fa`, `logout-all`, `promote`,
    `sso-only`, `enable`) run exactly as in 3.7 (no transaction, no `access_gen` write) unless the
    volume is a tx volume: the flag on in the CLI's environment, or the `tx_state.test_volume`
    marker (the only volume a PR5 gateway serves encrypted recordings from, so a CLI started
    without the flag still stamps it). On a tx volume the command and the stamp are one
    transaction; the command's stdout is held until the COMMIT returned, a failed stamp or commit
    rolls everything back, prints no success and exits non-zero.
  - *Revocation helpers:* `revoke_all_shares` keeps the 3.7 predicate UPDATE and the 3.7 guest
    loop; the fenced `(id, token)` path, `RETURNING`, the token-filtered guest disconnect and the
    guest join re-check run only when the flag is on. `txhub.revoking*` and
    `authz.access_change()` are no-ops. `BrowserClient.share_hash` is set for share guests but
    read only by the flag-on path.
  - *Signatures only:* `core.attach_replay` / `read_tail_tx` take a `grant` instead of a
    principal string, and `BrowserClient.send_bytes` accepts an optional `gate` (unused when the
    flag is off); the WebSocket routes build their decision closures without calling them.

#### 12.11.11 Implementation notes (PR6a, erasure journal)

PR6a ships `gateway/app/erasure.py` (journal, erasure, boot pass, attestation, freshness, restore
reconciliation, continuity quarantine, Owner recovery) behind the same flag; a real volume is still
refused at boot because the Store opens only test-fixture volumes until PR6b brings the migration
(`migration.ready()`). Where the code had to choose, it chose the stricter reading:

- **Journal.** As §12.11.4. `boot` runs after the Store opens and before `Store.recover()` and any
  reader: missing (head > 0), rollback, fork, a non-authentic entry at or before the head, another
  installation's journal or an unreadable one → `tx_descriptors.status = quarantined` for every
  readable recording, with the reason in the new table `tx_quarantine` (`journal:<diag>`), System
  health critical, erasure refused; terminals and new recordings keep working. A tail beyond the head
  is cut and kept as `erasures.wtj.tail-<ms>`. Journal ahead of the DB → step 2 re-applied per entry;
  a tombstoned sid that has an RK again is destroyed again. A journal fsync over its 5 s budget (or a
  failed append) tombstones the sid in memory, answers 503 `transcript.erasureUncertain` and refuses
  further erasures until the next boot decides from the file. The journal is created header-only at
  the first flag-on boot, so a tracked volume always has one.
- **Erase.** `POST /api/sessions/{sid}/erase`: permission `backups.manage` (Owner-only already; no new
  permission was added) **and** Owner @ all (`authz.is_owner_user`; a custom Owner-level copy is
  refused), a real fresh factor (`stepup.require_fresh_factor(..., real_factor=True)`: a passkey /
  TOTP / SSO ceremony within its 120 s window, never the password alone), the first 8 characters of
  the sid typed. Live session → 409. Step 2 is one transaction on the Store connection: live-share
  token and replay links of the sid revoked, `session_keys`, both descriptors, `tx_gaps` and
  `tx_quarantine` rows deleted, ledger `published → retired`, `erasure_head` advanced. A recording
  still in the plaintext migration inventory (`tx_migration` pending / failed) is refused
  (`transcript.erasePlaintext`): its plaintext is PR6b's to remove (PR6b: migrated first, then
  erased, §12.11.12). Per-host erasure is not in PR6a.
- **Attestation.** Destinations come from the configured off-host backup target (`cloudbackup.
  attest_destinations`): SFTP writes with `O_EXCL` (refuses overwrites); FTPS cannot, so each upload
  has a fresh name (`<inst>.erasures.<n>.<nonce>.wtj`); Google Drive and Dropbox have no read-back yet
  and are **never attested** (System health warning; a restore without the volume journal stays in
  quarantine). Retention touches only `webterm-*.wtbk`. Backoff 60 s … 30 min per destination.
  `tx_state.attested_heads` is updated monotonically; the route answers `attested` = every configured
  destination holds a head ≥ n (no destination → false, and System health says "survives restores
  on this volume only").
- **Freshness.** Required for a destination proof: every destination configured in the staged DB and
  on this host, plus any destination some source records with a head **newer than J\*** (a removed
  destination whose known head J\* already covers is not required, otherwise proof would become
  impossible after any change of destination). A J_v counts as proof only when its authentic prefix
  ends cleanly or with a partial tail (a bad entry inside is no proof).
- **Backup.** With the flag on, `_write_wts` writes `wts-content-2` whenever the dataset is tracked:
  the journal member cut at the DB copy's head (taken from the VACUUM copy, so a later erasure is
  simply not in it), the attested heads, `created`, and one `recordings` entry per descriptor of the
  copy. **WTX1 generations were not archived in PR6a** (every recording listed `excluded` /
  `wtx-not-archived` or `not-requested`); PR6c archives them through `backup_snapshot()`
  (§12.11.13). A tracked dataset whose journal is
  missing or does not match fails the backup, except the pre-restore safety copy, which is then
  written without the journal (v1; its own staging refuses it later: a diagnostic copy). Flag off:
  the PR5 path byte for byte (v1, no journal).
- **Restore.** Flag off: an archive with a v2 manifest or any tx artefact in its staged DB
  (`txstore.inventory`) is refused (`backup.erasureUnsupported`). Flag on, at stage: member vs
  manifest vs staged `erasure_head`, every staged descriptor named by the manifest, sources
  reconciled (`backup.erasureConflict` on divergence), J\* written into the staging, the decision in
  `restore.json` (`erasure: {state, proof, since, n}`). Destination journals are fetched by the
  restore route on the gateway's loop (`erasure.sync_fetcher`); the host CLI has none. At apply,
  under the restore lock and before any mutation: reconciled again against the live journal (a
  divergence refuses the apply with nothing changed). The proof is decided **once**, when the flag
  moves to `applying` (`erasure_proven` in the flag; on a resume the journal we published is not a
  J_v). Then J\* (the longest) becomes the volume journal, another installation's journal is moved
  to `backups/quarantine-<restore id>-erasures.wtj`, and without proof every readable restored
  recording is quarantined (`continuity`) with `tx_state.continuity = {unproven, since, n}`.
- **Lifting.** The janitor (`erasure.start`) retries attestation every 30 s and, while the continuity
  marker is set, every 10 min asks every destination for its head; with a destination proof it
  adopts a longer chain (tombstones applied), lifts only the `continuity` quarantine and clears the
  marker. A volume/destination divergence is a critical System health item, nothing lifted.
- **Owner recovery.** `GET /api/recordings/quarantine`, `POST /api/sessions/{sid}/recovery` (typed
  backup date + real fresh factor; only `continuity`, never `journal:*` or an unknown reason, never
  a tombstone), `…/recovery/release` (fresh factor), `…/recovery/requarantine`, and the audited read
  `GET /api/sessions/{sid}/recovery/transcript` through an `Access` for `OWNER_RECOVERY_ROUTE`
  (`txhub.recovery_authorizer`, re-checking the cookie and Owner status on every re-authorization).
  Every mutation is audited and sends a security e-mail. The Owner UI (3.8): Settings → Backup →
  *Encryption at rest*, fed by `GET /api/recordings/encryption` (metadata only), and **Erase
  permanently** in the host's session list and the replay player.
- **Inventory.** `txstore.inventory(data_dir, db_path)` is the one list of encrypted-recording
  artefacts (non-empty `session_keys`, `tx_descriptors`, `tx_files`, `tx_gaps`, `tx_migration`,
  `tx_quarantine`; the `erasure_head` / `attested_heads` / `continuity` keys; `erasures.wtj*` at the
  top; generation files under `transcripts/`), used by the flag-off boot refusal, the tracked-backup
  check and the restore staging.

#### 12.11.12 Implementation notes (PR6b, migration)

PR6b ships `gateway/app/migration.py` (inventory, order, janitor, crash rules, writer-start hook,
health) and the migration primitives in `txstore.Store` (`convert_plain`, the identity-checked
unlink). With them, `txhub.boot` opens a **real protected volume** when `WEBTERM_TX_RECORDINGS=1`
(still off by default; no compose file, example or installer sets it): `Store(real_volume=True)`,
then `erasure.boot`, `Store.recover()`, `migration.boot`; any of the three not ready → the Store is
closed and the boot refused. A legacy volume (no protected keyring) is still refused with the flag
on; a test-volume marker still needs a test gate. Where the code had to choose, it chose:

- **RK committed with the descriptors.** Step 2's RK is drawn in memory and inserted in step 5's
  transaction, not before step 3: `Store._open_plain` refuses plaintext once an RK exists, so an
  earlier RK would make a pending recording unreadable between steps 2 and 5. A crash before step
  5 leaves only `created` generations, which `Store.recover()` unlinks at the next boot.
- **Inventory.** `tx_state.migration_inventory` marks it taken (once per volume). A name outside the
  allowlist is a `failed` row keyed by its path (`transcripts/<name>`, kind `-`); a recording in
  both `transcripts/` and `arhiva/` → `failed` (`duplicate`), both files kept; a file without a
  session row in either directory → `orphan` (migrated with `origin = orphan`; no route serves an
  orphan yet, which is stricter than §12.11.5's owner-level download). `.cap-tmp`, generation
  files and `.wt-del-*` names are not inventoried. A later plaintext is never served (no row) and
  is listed as stray in System health.
- **Pairs.** Both kinds are converted in one transaction. When one kind is `absent` / `changed`, it
  goes `failed` and the other kind is converted alone (a one-kind recording).
- **Changed during the migration** (the pinned fd's identity differs after the read-back) → `failed`
  at once (§12.11.5 says retry later; the retry would fail at step 1 anyway).
- **Writer start.** `Store.before_writer` = `migration.at_writer_start`: a sid with `pending` /
  `orphan` rows is converted first (at most 2 at once, `list_epoch` = 1); the writer is **refused**
  (`transcript.migrationPending`, the hub does not attach) while a kind of the sid is still
  `pending`, `orphan` or `failed`. A failed row therefore blocks that session's terminal until an
  Owner resolves it (PR6c: the retry / discard routes, §12.11.13).
- **Unlink.** `renameat2` through libc or the raw syscall (x86_64, aarch64); unavailable, or a
  filesystem refusing `RENAME_NOREPLACE` → nothing is deleted, the row stays `converted` with the
  error, retried after the backoff (each retry re-verifies against the published descriptor).
- **Crash rules.** As §12.11.5. The re-verification of a `converted` row hashes the first `size`
  bytes the reader serves from the authentic descriptor (it must carry `converted`), so a live
  session that appended after its conversion is still checked; a quarantined descriptor is
  skipped until lifted.
- **Global flag** only when no row is `pending`, `orphan`, `failed` **or `converted`** (a converted
  row still has its plaintext on disk); then `arhiva/` is removed if empty (`config.ensure_dirs`
  recreates it empty at the next boot; harmless).
- **Erasure of a pending recording** = migrate, then erase: `erasure.erase` calls
  `migration.before_erase` (outside the lease, after the live check), which converts the sid and
  unlinks its plaintext through the identity check; destroying the RK then makes the converted copy
  unreadable. `transcript.erasePlaintext` still refuses whatever could not be migrated (`pending`,
  `orphan`, `failed`, or `converted` with the plaintext still present). A tombstoned sid's
  plaintext (a crash between the journal append and the migration, or a restore) is removed by the
  same identity-checked unlink without conversion, row `unlinked` with `error = erased`.
- **Retention.** With the flag on, `core.purge_archive` no longer touches `arhiva/` (the migration
  owns those files); the purge by `archived_at` is PR6c's (§12.11.13).
- **Inventory of artefacts.** `txstore.TX_STATE_KEYS` now includes `recordings_format` and
  `migration_inventory`, so a flag-off build refuses a volume that went through the migration.
- **System health:** `crypto.migration` (info while migrating, warning on failed rows, stray
  plaintext or leftover private names, ok once the flag is published). Never critical.

#### 12.11.13 Implementation notes (PR6c, backups, control socket, retention, failed migrations)

PR6c ships the remaining pieces before activation, still behind `WEBTERM_TX_RECORDINGS` (off = the
3.7 / PR5 paths byte for byte). Where the code had to choose, it chose:

- **One snapshot function.** `txstore.backup_snapshot()` is called from a backup THREAD by every
  protected writer (`backup._write_wts` → scheduled `.wts`, download, cloud / SFTP / FTPS upload,
  pre-restore safety copy, `hostops backup`, the control socket). With a live Store
  (`txstore.set_backup_source`, registered by `txhub.install`) step 1 runs on the Store's loop
  under its barrier (`run_coroutine_threadsafe`): `VACUUM INTO` with a 120 s progress-handler
  budget, the recordings listed from the copy only, gen_ids pinned. Without one (restore apply at
  boot, `hostops backup` with the app stopped) the boot lock stands in for the barrier. One
  snapshot per process (`_BACKUP_SLOT`, non-blocking: a second one → `backup.busy`).
- **fds per pair, not at step 1.** The pins are taken at step 1; each generation is opened when its
  pair is verified / emitted and checked against the ledger inode of the copy. A pinned name is
  never unlinked and generation files are never renamed or rewritten, so these are the same bytes
  with bounded fds (opening every generation at once could exceed `RLIMIT_NOFILE` on a large volume
  and fail the backup).
- **Legacy plaintext pinned by name.** `tx_migration` rows `pending` / `orphan` / `failed` of the
  copy are pinned by `(dir, name)`; the migration's identity-checked unlink defers while pinned (the
  row stays `converted`, the janitor retries after 60 s). The bytes come from a fd whose identity
  equals the copied row; a changed file → `excluded` (`legacy-changed`). Rows keyed by a path (names
  outside the allowlist) are not archived.
- **Verify, then emit.** Verify pass = `txstore.verify_generation_fd` (header, hdr_mac, every
  record, counts, the SEAL of a sealed generation and nothing after it), hashing exactly
  `phys_len` bytes. The emit pass re-hashes while copying; a difference → `BackupChanged`: the
  container is abandoned (`out` truncated) and rebuilt once with a new content key without that
  pair; a second one fails the backup. Exclusion reasons: `generation:<diag>`,
  `missing-generation`, `descriptor:<diag>`, `key` (an RK envelope that does not unwrap excludes its
  pair and the backup goes on: failing every backup on one bad row would leave no backup at all),
  `damaged`, `absent` (no new alarm for `absent`). Hold budget: pins at most 10 min, then
  `backup.busy`.
- **Restore.** Members `transcripts/<sid>.<k>.<gen>.wtx` are allowed directly under `transcripts/`
  only. At stage (`backup._stage_recordings`), `included` descriptors are decoded with the STAGED
  keyring and every generation must be a member of exactly `phys_len` bytes that passes the full
  check; descriptors not included are only listed (a pair excluded because its descriptor is
  damaged must not block the restore) → `absent`. The `.wtx` members must equal the included
  generations and the plaintext members must equal the `legacy` entries; a v1 archive with `.wtx`
  members is refused. At apply, after the DB copy, `txstore.rebind_restored_sync` binds the restored
  ledger and migration rows to the inodes the apply has just copied (otherwise `retire` and the
  migration's unlink would refuse them as not ours). `Store.recover` now skips `absent` descriptors
  (it used to mark them `damaged`).
- **Control socket** (`ctlsock.py`), as the protocol above. The socket is bound through
  `/proc/self/fd/<.ctl fd>/backup.sock`. `profile` accepts `portable` only (the WTS1 of the in-app
  download; hostops adds the passphrase layer itself, so no passphrase crosses the socket). Since
  rc5 the spool has no size cap (hostops streams it into WTBK2, §12.10.1); free space counts the
  spool, the DB copy that coexists with it and the gateway's reserve, and the worker writes under a
  hard budget (§12.10.1 "Size budget"). The SO_PEERCRED refusal is tested
  through `ctlsock.peer_ok` (the suite runs as root, which the rule admits). `hostops backup --live`
  uses the socket whenever the flag is set, the socket exists or the shared inventory finds any
  encrypted-recording artefact; no answer → exit 3, and `backup.sh` prints the refusal. System
  health: `crypto.backup_socket`.
- **Retention.** `txhub.purge_archived()` (the janitor's purge step when active, instead of
  `core.purge_archive`): every sid whose kinds were all archived before `now −
  ARCHIVE_RETENTION_DAYS`, with no writer, nothing in `recovery` and no migration row still owning
  plaintext → `Store.purge`: one transaction (ledger `published → retired`; RK, descriptors, gaps
  and quarantine rows deleted), then `retire` (deferred while pinned). No tombstone (Q1).
- **Failed migrations.** System health names up to 20 sessions with `failed` rows.
  `POST /api/recordings/migration/{sid}/retry` and `/discard`: `backups.manage` + Owner @ all + a real
  fresh factor + audit (+ a security e-mail for discard). Retry re-inventories the failed rows from
  the file now under their name (regular, one link; gone → `missing`) and converts; it is refused
  (`transcript.retryEncrypted`) when the sid already has an encrypted recording (the plaintext cannot
  be merged into it). Discard needs a closed session and the typed sid prefix (a tombstoned sid can
  never record again): rows → `pending` with the current identity (a crash after the journal entry
  is then finished by the boot's erased-sid rule), one journal entry (kinds = failed ∪ encrypted;
  an encrypted kind goes with it), then the identity-checked unlink.
- **A 3.7 archive restored onto a migrated volume** is converted, not refused: the restored 3.7
  database has no `migration_inventory`, so the next boot inventories the restored plaintext
  (`pending`) and the migration converts it; a sid erased on this volume is tombstoned again by
  `erasure.boot` before the migration, whose erased-sid rule deletes its plaintext without
  converting it. A v2 backup restores its `legacy` plaintext with the migration rows rebound to the
  copied inodes.

**PR6 review fixes** (`.audit/2026-11-25-encryption-pr6-codex.md`):

- **Restore against the live committed head (H1).** Stage and apply read the LIVE database's
  `erasure_head` (n + MAC) and `attested_heads` before the live journal (an erasure appends the
  journal before it commits the head, so the journal read after is never behind), same
  installation only. J_v proves continuity only when it holds that head; a shorter journal, a
  damaged committed entry or a fork never does, bytes after the head are a crash tail as at boot.
  When no source reaches the head the restore is unproven. Apply re-reads the live head under the
  boot lock (an erasure between stage and apply raises the threshold), then keeps the threshold
  and the merged known heads in the restore flag (`erasure_threshold`, `erasure_known`): a resumed
  apply decides from the flag (the live DB may already be the restored one) and re-checks that the
  journal left on the volume holds the threshold; a journal the apply itself published is never
  J_v. The continuity marker carries `threshold` and `known`.
- **The whole cohort is quarantined (H2).** Without proof, `tx_quarantine` (reason `continuity`)
  gets every readable descriptor and every (sid, kind) still in plaintext: migration rows that own
  a file and 3.7-named files under `transcripts/` / `arhiva/`, with or without a row. The pending
  plaintext reader, the writer start (after its start-of-writer conversion) and the migration
  respect it: a converted descriptor of a cohort member is born `quarantined`. Recovery is the
  normal Owner flow on the converted descriptor; release lifts only the kinds it releases.
- **Destinations (M1, H3).** A destination proves only with an authentic head (an empty listing
  never does, nor an object with zero entries — R4-H1 — nor a destination holding a newer object
  that cannot be authenticated — R4-H2) that reaches max(its known head, the threshold), at stage at least n = 1.
  *Gap (R5-H1).* A newer object a destination holds and nobody could authenticate may hold an
  erasure we do not have (and so may a fork: two authentic journals there that diverge, R6-H1,
  kept as a gap at the highest n that destination lists): the restore keeps it as `unverified` {destination: n} through the stage
  summary, the flag and the continuity marker (merged with the live marker's), folds n into the
  known heads and makes the destination mandatory. While a gap is kept, the volume never proves,
  at stage or at apply (first or resumed), even with J_v reaching n (equal numbers are not the same
  chain); only `try_prove` lifts it, once that destination answers with an authentic journal
  reaching n. An Owner retire of that destination keeps n as a known head. Apply never
  lifts a quarantine on a stage proof by destinations (it cannot re-fetch them at boot): it writes
  the marker and the janitor's `try_prove` re-fetches live. `try_prove` uses only what the marker
  knew at the restore (our own later uploads prove nothing: a destination nobody knew to hold a
  head cannot prove), reads every object above the restore's n (≤ 64) and refuses a fork among
  them, then re-checks UNDER the barrier with a CAS on the journal file: adoption, tombstones, one
  transaction (destroy, monotonic DB head, lift) in the same critical section as erase's append; a
  destination chain that does not extend the current journal is a conflict (nothing adopted,
  quarantine kept). Attested objects are re-listed hourly; a vanished one is uploaded again.
- **Global format flag (M2).** `recordings_format = wtx1` also needs a residual inventory under the
  Store barrier with no plaintext name and no unexplained `.wt-del-*` name (`format_block` in
  System health says why it waits). `_absent` tells "verified absent" (no private name at all:
  `unlinked`, error `absent`) from a conflict (a private name holding another file: `failed`). The
  identity check assumes no other process with write access to `transcripts/` races the gateway; an
  unlink never removes copies made elsewhere (backups, filesystem snapshots).
- **Control socket budgets (M3).** The in-flight slot is taken synchronously before the first
  await and released by the worker's completion callback on every path; at most 2 ready spools,
  and ready spools + the new estimate ≤ half the filesystem; an unknown free space refuses. The
  free space must hold the estimate + 10 %, the DB copy and the reserve (§12.10.1 "Size budget").
- **Flag off (M4).** A flag-off backup takes the boot's decision: any shared-inventory entry
  refuses, generation files without ledger rows included (reported as orphans). Other flag-off
  differences, by design: restore refuses a v2 archive or any encrypted-recording artefact in the
  staging (`backup.erasureUnsupported`); `hostops backup --live` uses the socket whenever it exists
  or the inventory finds an artefact (so a flag-off host with a socket left still never reads the
  volume directly); a clean legacy volume keeps the 3.7 writer and retention.
- **Answers.** Erase and discard say `state: destroyed` (DB step committed) or `journalled`
  (durable in the journal, completed at the next boot); discard adds `plaintext: {kind: unlinked |
  absent | kept | failed}`, the physical outcome of the plaintext. No frontend consumer reads
  `erased` / `discarded` as "destroyed".

**PR6 recheck fixes** (1560abf, same audit file, "Recheck"):

- **The threshold survives every later restore (R-H1).** Stage and apply read the threshold from
  three places and merge them: the live DB's committed head, the live DB's continuity marker (an
  earlier restore without proof) and the continuity marker inside the backup's own DB (a dataset
  exported while quarantined). The highest n wins; the same n with two MACs is a conflict and the
  restore is refused (`erasure.merge_threshold`). The merged threshold, known heads and mandatory
  destinations go into the flag and the new marker, so a second restore, a re-import or a backup of
  a quarantined dataset never lowers it, and only a proof reaching it lifts the quarantine.
- **Boot with an invalid journal quarantines the whole cohort (R-H2).** A missing, rolled-back,
  forked, foreign or broken journal at boot quarantines the same cohort as a restore without proof
  (`erasure._quarantine_cohort_sync`): readable descriptors, migration rows that still own
  plaintext and 3.7-named files (listed through the Store's directory fd), with reason
  `journal:<diag>`. That reason is never replaced by `continuity`, survives the conversion (the
  descriptor is born `quarantined`; the hash-only re-check still lets the verified plaintext be
  unlinked). Owner recovery opens it only on the strict terms of §12.11.8 (2026-11-26) and never
  releases it. The writer start refuses any sid with a quarantine row, whatever the reason. A
  later clean boot does not lift it.
- **No new branch under an unreached threshold (R-M1).** While the continuity marker's threshold
  (or a destination head it knew) is beyond the local journal, `erase` and the discard of a failed
  migration answer `409 transcript.erasureBehind`: a new local entry would be a second entry n+1
  next to a committed one we cannot see.
- **Mandatory destinations are kept (R-M2).** The marker keeps `required` (every destination that
  was mandatory at the restore); `try_prove` requires them on top of the configured ones, so
  replacing an unanswering destination proves nothing. A destination that is gone is dropped only
  by the audited Owner override of §12.11.8 (2026-11-26). More known heads than `KNOWN_MAX` set
  `overflow`, which never proves.
- **Quarantine instead of refusal, the conditions.** The threshold is durable (above), the cohort
  covers every representation (descriptor, migration row, 3.7 file), and nothing automatic turns
  missing proof into access: while the local journal is behind the threshold, `release` (back to
  normal access) answers `409 transcript.releaseBehind`, and while the marker still owes off-host
  proof (`unverified`, `required`, `overflow`) or a fork was seen, `409 transcript.releaseUnproven`
  (R6-H2). The audited Owner recovery read stays the
  only, exceptional, access.
- **Owner decisions of 2026-11-26, as built.** `erasure.recover_journal(st, sid, diag)` re-checks,
  under the sid's lease and in one transaction, that every descriptor is `quarantined` with reason
  exactly `journal:<diag>`, that `diag` is this boot's diagnosis with `erasure_journal_broken` in
  System health, that the sid is not in the Store's tombstone set and that its `session_keys` row
  exists. `release` raises `transcript.releaseJournal` for a `journal:*` reason before anything
  changes; `requarantine` accepts both reasons. `list_quarantined` adds `recovery`
  (`continuity` | `journal` | null) and, for a journal one, `confirm_word`.
  `erasure.retire_destination` changes the marker under the Store barrier (the CAS `try_prove`
  re-checks), reads the configured destinations strictly (a provider error refuses with `503`,
  never "none configured") and keeps `known`.
- **Recheck (888c6b2) fixes.** *R2-H1:* the erase intent (`tx_erase_intents`, `db.SCHEMA`; listed
  in `txstore.TX_TABLES`, so a flag-off backup refuses a dataset holding one) is committed by
  `_journal_and_destroy` before the append (fault point `intent-committed`) and cleared by
  `_destroy_sync` in step 2's transaction; `boot` → `_complete_intents` completes or keeps it
  (§12.11.4 "Every boot"); `backup._erasure_apply_plan` reads the live intents (same installation;
  unreadable → `ErasureConflict`, more than 256 → refused), keeps them in the flag
  (`erasure_intents`) and `carry_intents_sync` writes them into the restored database right after
  the DB copy. `recover_journal` checks the tombstone set, the intent and the RK first, then
  `_journal_recovery_proof` (destination fetch with `check_from` = the known top, one chain,
  tombstones, gap), then the same checks again in the status transaction. This closes the earlier
  known limit (an entry fsynced, step 2 never committed, the entry then unreadable): the intent
  survives it. A volume written before intents existed has none; 3.8 is unreleased, so no such
  volume exists outside tests. *R2-M1:* `retire_destination(st, dest_id, audit_row=…)` re-reads
  `app_settings` `cloud_*` inside its `BEGIN IMMEDIATE` transaction (a settings save while it waits
  for the barrier is seen and refused with `transcript.destinationConfigured`) and inserts the
  audit row in that transaction. *R2-M2:* `decide_restore` (volume proof) and `reconcile_apply`
  (`known=`) require J_v, and the journal published, to reach max(threshold, every kept known
  head); the apply plan's `reach` (resume) checks the same.
- **Recheck (6678938) fixes.** *R3-H1/R3-H2:* `_journal_recovery_proof` reads the provider strictly
  (an error is `recoveryUnreachable`, never "no destination"), requires every configured destination
  and every destination the marker still requires to answer, puts the readable local prefix
  (`_s.damaged`) in the one-chain check, compares the MAC at every required head
  (`_recovery_heads`: DB head, marker threshold; overflow → none), and succeeds only on an
  authentic destination chain that reaches all of them and the known top. New codes
  `transcript.recoveryNoDestination`, `recoveryUnreachable`, `recoveryNoJournal` (409).
  *R3-M1:* `_journal_and_destroy` tombstones before the intent transaction, lifts it only on a
  confirmed ROLLBACK, and on `CancelledError` (intent or step 2) records the sid in
  `_s.cancelled`, sets `intent-cancelled` / `commit-cancelled` and wakes the janitor, whose
  `resume_intents` settles each sid under lease → barrier; it also re-checks diag / uncertain /
  behind under the barrier (R-M1). *Restore:* `_erasure_apply_plan` also inventories the intents
  for `Live("bad")` (unreadable → `ErasureConflict`); `intents_in` treats only the missing table as
  "none". *R2-M1:* `retire_destination` requires `audit_row` (a caller without one is refused
  before anything changes).
- **Recheck (1c4bd4a) fixes.** *R4-H1:* `fetch_head` never returns a zero-entry object (a WTJ1
  header carries no MAC); `decide_restore` (stage, apply, `try_prove`), `_journal_recovery_proof`
  and the attestation read-back refuse a zero-entry journal explicitly as well. *R4-H2:*
  `fetch_head` (both modes) records the highest n of every object it could not authenticate; one
  above the best authentic journal raises `Unverifiable`, which `fetch_all` reports as
  `DestResult(ok=False, error="unverifiable", unverified=n)`: the destination answered but proves
  nothing (restore / `try_prove` → not proven, recovery → `recoveryGap` naming the destination and
  n). An empty listing stays distinct (`ok=True`, no journal). Removing or repairing the object is
  the way out; the per-destination rule is stricter than "covered by another destination's chain",
  on purpose. *R4-M1:* `resume_intents` unlinks the sid's `retired` generations after the barrier
  (still under the lease) whenever it settles the sid as erased.
- **Recheck (46097a2) fixes.** *R5-H1:* `Decision.unverified` / summary `unverified` → flag
  `erasure_unverified` → marker `unverified` (`Terms.unverified`, `Live.unverified`);
  `decide_restore` folds it into `known` and `required` and refuses `proof="volume"` while it is
  not empty (any fresh `unverifiable` result refuses every proof); `reconcile_apply(unverified=)`
  and `_erasure_apply_plan` never prove with one; `try_prove`, `_behind`, `_known_top` and
  `_required_dest_ids` treat it as an obligation; `retire_destination` moves it into `known`.
  *R5-M1:* `fetch_head` reads every variant of the best authentic n (an unread one for the budget is a
  gap, `Unverifiable`), checks the authentic prefixes of damaged objects against the chain
  (`ErasureConflict`), and treats a damaged object at the best n as `Unverifiable`. *R5-L1:*
  `_s.cleanup` {sid: tries, next} is set under the barrier before the sid leaves `cancelled`;
  `run_cleanup` (after `resume_intents`, and on every janitor pass) retries with backoff
  (`CLEANUP_BACKOFF` doubling to `CLEANUP_BACKOFF_MAX`) and raises `transcript.erasureCleanup`
  from `CLEANUP_ALARM_AFTER` failures. A restart loses the task; the boot's retired-generation
  collection covers it then.
- **Recheck (464852b) fixes.** *R6-H1:* `fetch_head` tags a fork it detects with the highest n the
  destination lists; `fetch_all` reports it as `DestResult(error="conflict", unverified=n)`, and
  `decide_restore` treats `conflict` like `unverifiable` (`erasure.GAP_ERRORS`): every proof refused,
  the gap kept in the summary → flag → marker, so neither the first apply nor a resumed one, nor a
  later restore reading the live marker, accepts the volume journal as proof. The restore is not
  refused (the database is still restored, its recordings quarantined); the fork is logged at stage
  and `try_prove` keeps refusing while it lasts. *R6-H2:* `erasure.release` (checked before and again
  in the status transaction, with a CAS on the marker) refuses with `transcript.releaseUnproven`
  while the marker has `unverified`, `required` or `overflow`, or `_s.conflict` is set; `_behind`
  stays the numeric check for `erase` / discard (a new local entry next to a gap at the same n does
  not create a fork that was not already there). *R6-L1:* `_cleanup_delay` caps the exponent before
  the multiplication; `run_cleanup` keeps a task whose `retire` returned `deferred` (re-checked after
  `CLEANUP_BACKOFF`, not a failure), so an unlink that fails after the last unpin is retried.
- **Recheck (b8deb0d) fixes.** *R7-H1:* `fetch_head` attaches the authentic branches to the
  `ErasureConflict` it raises (`DestResult.branches`); `merge_conflict` / `conflict_union` build the
  record (`Terms.conflict`, `Live.conflict`, `Decision.conflict` → summary `conflict` → flag
  `erasure_conflict` → marker `conflict`); `_record_conflict` persists it under the barrier and
  applies every branch's tombstones (RK destroyed, intents); `boot` re-creates intents from it;
  `try_prove` records any fork and returns False while a record exists; `reconcile_apply` and the
  apply plan never prove with one; `recover`, `recover_journal` and `release` refuse;
  `resolve_conflict` (route above) and `retire_destination` are the only ways out; `fetch_head(ignore=)`
  skips the heads a resolution rejected. *R7-L1:* `_s.conflict` is cleared only together with the
  durable record (resolution, or the retire that closes it); System health and release read the
  record itself, so a restart keeps the diagnosis.
- **End-to-end rehearsal follow-ups (owner decisions 2026-11-26).** *An old server behind its
  destination:* a second server of the same installation (a parallel restore, a copy started by
  mistake) used to learn the newer server's erasures only at its next restore, so a recording
  erased there stayed readable here. `observe_destinations` runs on every janitor pass after
  `attest_once`: per configured destination it lists the objects of this installation named at or
  above the local head (not the one we attested, not one already checked: `_s.observed`, ≤ 256,
  our own FTPS nonce names included before upload, a fixed SFTP name only after its read-back) and
  reads them (≤ 64, else a gap). An authentic journal that extends ours (or the authentic prefix
  of a damaged one) is adopted under the barrier with a CAS on the journal file
  (`_adopt_locked`: journal replaced, tombstones, one transaction destroying the new sids and
  advancing the committed head; no lift); a fork with ours is recorded through `_record_conflict`
  (INV-14: its erasures applied at once) and not re-read every pass; an object strictly newer than
  our head that cannot be authenticated (a damaged one, a lying name, more than 64) quarantines
  the whole cohort (`_quarantine_ahead_locked`: the continuity marker created or extended with
  `unverified` + `required` for that destination, so erase refuses as `behind` and `try_prove`
  lifts it only when the destination answers an authentic journal reaching n) and System health
  shows the critical `erasure_dest_ahead` while it lasts. A damaged variant at our own n is not a
  gap (an interrupted FTPS upload of ours would otherwise quarantine a healthy server); an
  unreachable destination concludes nothing and is listed again after the attestation backoff
  (`_s.obs_retry`). *Legacy copies off-host:* `crypto.legacy_copies` also
  lists (names only, `cloudbackup.list_remote_archives`, 15 s budget) the `webterm-*.wtbk` archives
  at the configured destination and counts those named before the volume was first seen protected
  (`app_settings.crypto_protected_since`, written at the first check on a protected volume: at or
  after the real migration, so it errs towards warning) or with no date in the name; a destination
  that does not answer adds nothing.

#### 12.11.14 Compressed records: `WTX1` version 2, and the recompaction of version 1 (3.8 rc6)

*Why.* AES-GCM output does not compress. With recordings encrypted (production since rc5: 274
recordings, 3.9 GB), the nightly host backup grew from 274 MB (gzip of the plaintext) to 4.1 GB,
and the volume pays the full plaintext size too. Terminal output typically compresses 10–15×. So
the records are compressed **before** they are encrypted. Normative; where §12.1 or §12.11.0–13 say
otherwise for a version-2 generation, this section wins.

**Encoding (header version bump, not a flag).**

- *Header:* exactly §12.1 with `ver u8 = 2`. The byte is under `hdr_mac` (HMAC-SHA-256 under
  K_hdr), so changing it breaks the header MAC. The expected version comes from the descriptor
  (below), never from the file: a reader called with version 1 refuses a version-2 header
  (`bad-version`) and the reverse, before any record is read. Keys, labels, nonces (8 × 0 ‖ seq
  u32 BE), AAD (hdr_mac ‖ the 9 record-header bytes), seq succession and the SEAL are those of
  version 1. Version 1 is not deprecated: every reader keeps reading it.
- *Record types:* in a version-2 generation the DATA types are **3 `ZSTART`** (a fresh
  raw-deflate context starts with this record) and **4 `ZCONT`** (continues the context of the
  previous record); type 1 is refused there (`bad-type`), and 3 / 4 are refused in a version-1
  generation. SEAL stays type 2, len 48. The type is in the AAD.
- *DATA plaintext (what AES-GCM encrypts):* `ulen u32 LE ‖ z`. `ulen` = the record's plaintext
  length, 1..65 536 (the §12.1 DATA limit, now on the uncompressed bytes); `z` = raw deflate
  (RFC 1951, window 2^15, zlib `wbits = −15`) of exactly those bytes, ended by a `Z_SYNC_FLUSH`,
  1 ≤ len(z) ≤ ulen + 64 (`Z_SLACK`). Record `len` is therefore 5..65 604 and is checked from the
  record header before the body is read. The deflate bytes are not normative (any valid encoding
  is accepted; the writer uses level 6): the reader's rules are.
- *Reader rule per record* (after the tag verifies): with the block's context, inflate `z` with
  the output capped at `ulen` (`decompressobj.decompress(z, ulen)`); it must yield exactly `ulen`
  bytes, consume `z` whole (any leftover input must yield no byte), and must not end the deflate
  stream (no BFINAL block). Anything else → `bad-zlen` / `bad-deflate`. A `ZCONT` with no open
  context (the parse did not start at a block start) → `bad-block`.
- *SEAL:* `data_count ‖ plain_len ‖ SHA-256(DATA tags)` as in version 1; `plain_len` is the sum
  of the `ulen`s (decompressed).
- *Physical length:* no longer a function of `plain_len`. The descriptor carries `phys_len`
  (authenticated) and checks it within `phys_bounds`: 96 + 30·n (+ 73 sealed) ≤ phys_len ≤ 96 +
  plain_len + 93·n (+ 73), n = data_count.
- *Descriptor (WTD1, `ver` unchanged):* the generation's `state u8` carries the file version in its
  high nibble: `state | (ver − 1) << 4` (0x01–0x03 = version 1, so every existing descriptor encodes
  byte-identically; 0x11–0x13 = version 2; any other nibble → `bad-state`). It is under the
  descriptor MAC: a reader knows from authenticated data which parser a generation needs before it
  opens the file, and stripping the version (descriptor or header) is refused. The list may mix
  versions (a session that started before the upgrade).
- *Index (`WTI1`):* the header `ver` byte is the generation's version (1 or 2); a reader refuses an
  index of the other version. For version 2 every entry must name a `ZSTART` (the reader checks
  the record it starts at), and the offset rule becomes the per-record bounds: 96 + 30·seq ≤ file
  offset ≤ 96 + logical + 93·seq, with the same bounds on the step between entries. The index stays
  HMAC'd under K_idx and is still only a cache.

**Where the context resets (seekability).** A block = the records from one `ZSTART` to the next.
The writer starts a block at seq 0 (every generation and every segment: a new generation is a new
writer), at every index point it records (`Writer.append(…, reset=True)`, the hub's 1 MiB
`INDEX_STRIDE`), and at the latest once a block holds 1 MiB (`Z_BLOCK`) of plaintext; nothing
follows a SEAL. A reader may start only at seq 0 or at an index entry, i.e. at a `ZSTART`, and from
there decodes on its own; inside a block, one streaming context with a sync flush per record keeps
the ratio (small records still compress against the 32 KiB window). An index rebuilt by a verified
parse only records `ZSTART`s.

The reset bound is a **reader-enforced invariant**, not only the writer's schedule: a `ZCONT` is
valid only while its block holds fewer than `Z_BLOCK` plaintext bytes since the last `ZSTART`; a
continuation once the block has reached 1 MiB is corrupt (`bad-block`, every reader path: cursor,
seek from an index entry, `verify_full`). A record may cross the threshold, so one block holds at
most `Z_BLOCK + 65 535` bytes (`Z_BLOCK_MAX`: the threshold minus one, plus one full record).
Compatibility: this is exactly the rule every version-2 writer has applied since the format
existed (start a block when it holds ≥ `Z_BLOCK`), so every version-2 file a 3.8 build wrote reads
unchanged; only a file whose authenticated records continue a context past the bound (a key holder
writing it on purpose) is refused.

**Bounds against decompression bombs.** Per record: the output is capped at `ulen` ≤ 64 KiB before
inflating, and `z` ≤ ulen + 64 — at most 64 KiB of output per authenticated record, ~65 KiB of
input. Per generation: the running decoded total is checked against the descriptor's `plain_len`
record by record (`plain-len-mismatch` as soon as it would pass it, and at the watermark), the
SEAL's `plain_len` must match, and readers' budgets (`Budget.total`) are charged on decoded bytes.
The physical budget (`PHYS_PER_PLAIN`) is raised to the version-2 worst case (94 B per plaintext
byte for a 1-byte record). Every byte is authenticated (AES-GCM) before it reaches the inflater,
so only a key holder can craft a bomb; the caps hold anyway.

**Length side channel at rest (decision).** Version 1 already stores exact record lengths, and §2
N4 lists sizes, mtimes and write rhythm as metadata that survives encryption. Compression makes
the stored length of a record depend on its *content*: an attacker who (a) can inject bytes into a
session's output (a log line printed in a tailed file, a crafted file name in an `ls`), and (b) can
observe the stored size of that recording repeatedly at rest (successive backups, a live copy of the
volume), can mount a CRIME-style oracle: guesses that match a secret shown in the same deflate
window compress better. Weighed:

- The oracle needs both an injection point and *repeated* at-rest observations of the same
  recording, plus the secret on screen within 32 KiB of the guess and in the same block. A single
  copy of the volume (§2's main capture) gives one observation per record.
- Records are batches of a checkpoint (often many writes): a guess mixes with whatever else the
  session printed in that interval, which blurs the signal but does not remove it.
- **No compression across sessions, kinds or generations:** each (sid, kind) generation has its own
  writer, its own context and its own keys; nothing of one session influences another's length.
- **The context resets once a block reaches 1 MiB (at most 1 MiB + 65 535 bytes per block,
  enforced by the reader) and at every index point**, so the mixing is bounded to
  one block (and in practice to the 32 KiB window).
- Terminals rarely echo secrets typed by the user (passwords are not echoed); secrets *printed*
  (`cat .env`) are the exposed case.

Decision: accept the residual risk for the 10–15× saving, document it here and in INSTALL, and
give the operator an off switch: `WEBTERM_TX_COMPRESS=0` makes every new generation version 1 again
(writer, cap, migration) and stops the recompaction; readers keep reading both. Padding record
lengths to buckets was considered and rejected for now (it costs most of the ratio on small records
and does not remove a repeated-observation oracle).

**Writers.** Every new generation is version 2 (`Store.write_ver`, from `WEBTERM_TX_COMPRESS`): the
recorder's live and rolled generations, the cap / merge generation T, the plaintext migration
(§12.11.5) and the recompaction below. A writer that fails after compressing a record is broken for
good, as for an I/O error (§12.1): the deflate context has moved on. Tiny records cost ~9 bytes
more than in version 1 (4 for `ulen`, ~5 for the flush); production's records average ~60 KiB.

**Recompaction of version-1 recordings** (`Store.recompact`, orchestrated by the migration janitor,
`migration.recompact_once`, every pass after the plaintext migration). Production's existing
recordings shrink without an operator command:

1. *Candidates* (`recompact_candidates`): every descriptor of the sid authentic, status `ok`, no
   quarantine row, no erase intent, not tombstoned, no `live` generation, at least one version-1
   generation. Largest first. *Work budget:* each attempt is charged, **before it runs and whatever
   its outcome** (success, a late failure, a CAS or erase refusal), its estimated I/O,
   `recompact_work` = 2 × the physical bytes of every generation of each kind it rewrites (all of
   them, version 2 included: a kind with one version-1 generation is copied whole; read once by
   the full source verification, once by the copy) + 3 × their decoded bytes (the new generation
   written, then read back twice; incompressible worst case). A pass charges at most
   `RECOMPACT_PASS_BYTES` (256 MiB of work). An attempt larger than a pass runs only alone, in a
   pass that owes nothing, and its excess is a debt the next passes pay before attempting anything,
   so n passes do at most n × 256 MiB + one attempt of work; one above `RECOMPACT_MAX_ATTEMPT`
   (1 GiB) never runs in the background (it stays version 1, readable; System health: *too large to
   compress in the background*). Both the pass charge and the ceiling are *estimates* taken from
   the candidate scan, before the lease: output framing (record headers, tags, header, SEAL) is not
   counted, and the descriptors are re-read under the lease, so actual work can exceed the
   estimate by that framing (≈ 0.05 % for incompressible data). Debt lives in the process and a
   restart starts with a fresh allowance. A sid with a running or starting writer is skipped (only its
   coordinator publishes, §12.11.1); it is taken after it closes. Compression off → nothing.
2. *Under the sid's lease:* the eligibility is re-read; free space ≥ the old generations + 64 MiB
   (else postponed); every old generation is **pinned** (§12.11.3, `retire` defers).
3. *Full source verification* (Codex M1): a reader snapshot per kind, and every source generation
   checked whole on the snapshot's own fds, the ones the copy then reads (`verify_generation_fd`):
   header and `hdr_mac`, every record, count and logical length; for a sealed generation the SEAL
   (count, length, tag hash) and the exact physical end (`phys_len`, no byte after it); for a
   recovered one exactly its committed prefix (bytes past `phys_len` are ignored, as for every
   reader). A range read authenticates only the bytes it returns, so without this a generation
   with a damaged SEAL or trailing bytes would be replaced by a valid version-2 copy and the
   evidence lost. A source that fails (`RecompactSourceCorrupt`) is **not touched**: nothing is
   created, its status, quarantine state and files stay as they are, the janitor raises
   `transcript.recompactSourceCorrupt`, System health names the session (*failed their integrity
   check and were left untouched for investigation*), and it is not retried until a restart.
4. *Per kind:* the snapshot of the whole recording (the reader path: verified parse) is copied
   into **one** new version-2 generation through `reserve_and_create` (ledger `reserved` →
   `created`, `O_EXCL`, inode recorded) and hashed (SHA-256, length) on the way. Plaintext exists
   only in memory: nothing but encrypted records is ever written to disk.
5. SEAL, fsync of the file and of the directory; `verify_full` on a new read-only fd of the same
   inode; then the new generation is read back **through the reader** (a probe descriptor) and must
   hash to the same SHA-256 and length as the source — byte-identical replay, or nothing is
   published (`readback`, the new files retired).
6. *One transaction under the barrier* (`_recompact_txn`): refuses (INV-14) when the sid is
   tombstoned in memory or has an erase intent; CAS on the RK envelope, on every descriptor (exact
   blob and version, status `ok`) and on the quarantine; then each descriptor becomes `(T,)` with
   version + 1 (flags, `list_epoch`, `committed_at`, `archived_at` unchanged: the logical content
   is identical, offsets and gap markers stay valid), T `created` → `published` (identity checked),
   the old generations `published` → `retired`. An uncertain COMMIT is resolved by re-reading the
   descriptors on a fresh connection.
7. *After the commit:* the old generations are retired (unlinked once no reader, cache or backup
   pins them). Readers that opened before keep reading their fds (§12.11.2).

Crash and restart: before the commit only `created` rows exist (`recover()` unlinks them at boot;
the old generations still serve); after it the old rows are `retired` (unlinked the same way). Each
pass re-derives the candidates from the descriptors, so the job is idempotent: a recording already
version 2 is never touched again. Erasure: `erase` takes the same lease, so it runs before or after
a recompaction, never in the middle; a tombstone or an intent appearing by any other path (boot,
restore, journal adoption) is caught by the in-transaction check, and an erasure after the commit
retires T like any published generation. Backups: a snapshot taken before the commit lists and pins
the old generations (copied whole, then unlinked at release); one taken after lists T. System
health (`crypto.migration`): *Compressing encrypted recordings: n done, m left (MB), saved MB* while
candidates remain; a failed sid → warning *could not be compressed … still readable* (its old
generations keep serving, retried after 1 h); a source that failed its full verification → warning
naming the sessions (step 3).

Tests (§12.11.7 style): `txformat_test` (vectors, round trips at every reset, seeking from every
index entry, tamper cases: flipped byte, truncated record, output past `ulen`, short output,
BFINAL, a continuation at a block start, a continuation chain past the reset bound (and the
longest legal block accepted), a version byte stripped, cross-version record types and
indexes; ratio ≥ 5× on terminal-like output), `keyring_test` (descriptor version nibble),
`txstore_test` (v2 live / sealed reads and index seeks, recompaction byte-identical and idempotent,
live / quarantined / erased / intent / CAS refusals, a pinned old generation, a crash at every step
then resume; a truncated source, a missing or damaged SEAL, trailing bytes, a corrupted middle
record and a damaged recovered prefix each refused with the source untouched, a recovered source
with an uncommitted tail accepted), `migration_test` (janitor budget, health progress / warning /
done, backoff, convergence ≥ 5×; repeated late failures and CAS refusals charged within each pass,
the debt of an oversized attempt, the attempt ceiling; a corrupt source alarmed, named, never
retried, the others recompacted), `erasure_test` (an erase requested mid-recompaction), `txbackup_test` (a
recompaction under a running backup snapshot, v2 members restored byte-identical).

## Appendix: Test vectors (v1)

The same values are asserted in `tests/txformat_test.py` and `tests/keyring_test.py`; a change to
any byte here is a change of the on-disk format. All values hex.

Inputs: RK = `000102…1f`; gen_id = `101112…1f`; sid = `00112233445566778899aabbccddeeff`;
created = 1795305600000 ms; DATA 0 = `"hello\r\n"`, DATA 1 = `"$ ls\r\n"`; kind 1. MK = `404142…5f`;
KWK = `606162…7f`; FK = `808182…9f`; installation id = `a0a1…af`.

| Value | Bytes |
|---|---|
| K_hdr (kind 1) | `98614479f133a6f48d9474d9b18b32c6629e5523d5695e6e06a68fd56dec24c1` |
| K_rec (kind 1) | `cc213e3065fa21cfa24a4d84c53470c50aeea39e37e4c05040cc4cd61ca3e6cc` |
| K_idx (kind 1) | `e7e93680d905ca244d72c0644a416f312075221060263a1fed418a154d2d763d` |
| header ‖ hdr_mac | `5754583101010000101112131415161718191a1b1c1d1e1f00112233445566778899aabbccddeeff00748d00a201000000000000000000000000000000000000bba285dcda26b655a9f417b309c4cda2ff8d317dca59ed35b7278f8612f7d304` |
| DATA seq 0 | `010700000000000000783d8f7570bd6378c394721f88db2f579d9755a88dc4e7` |
| DATA seq 1 | `01060000000100000056ae7534a5ee15608a5306ee3be7eb3240d764b7d95a` |
| SEAL seq 2 | `023000000002000000ecf2a2207beb5e68abd6e36b09d2357a84609519de2ef0f48cba731ebedf29a5078aeacbe294bb286be63aeb32653aa8fff6ae47f122908b04b44595f25d057a` |
| zero-DATA generation (kind 2, whole file) | `5754583101020000101112131415161718191a1b1c1d1e1f00112233445566778899aabbccddeeff00748d00a201000000000000000000000000000000000000b431b09f12712547f8d74193369016de7b8b883dad7a3ceeba47335213466b5c0230000000000000001f49d8f9d7956aadb2c7207cce695467662a48cd8359662e0287d2205e2e1322c8e8a9dc5f178b3305a6540d98895fe535262c337f54526386817f15925faf89` |
| MK id | `52062057e5bbb03e34bb12c0d05de434` |
| K_man | `071c9f0dce956063b924440880505ea8f4df662d9a0395e4a984ec344e3f8933` |
| K_mw | `09f2a4c3196240724b7d9582a2b26e088c0db5320a2d2000eff8d46627b9c19b` |
| K_desc (from KWK) | `804e4639edacf6eb3b2d9f2316c4c8745bebc186c47e44ef3ab62a2881b9f3f5` |
| K_erase (from KWK) | `ee47abe8074d9cf1b1afcd0bb95415e16a0efd293e5a9c78b2ba9cb1e0687774` |
| `WTJ1` entry 1 (installation id and sid above, time = created, kinds 3, rk_hash = SHA-256 of the RK envelope below; asserted in `tests/erasure_test.py`) | `010000000000000000748d00a201000000112233445566778899aabbccddeeff038e48527f10ac19ed28318060b2fc672da8c3966d74d969c5fb053a4c6894f22b02a1a58372b92c4ad2b929a00304c3ebbcc67cfab8459a59c37de170e31c05c2` |
| `WTJ1` journal SHA-256 (header ‖ entry 1 ‖ entry 2: time + 1000 ms, sid `000102…0f`, kinds 1, rk_hash zero) | `7e6ae2e4e0a2ec1ada1a61563cf79f5899f42611a0513b17efe0aaba1ff6ee6a` |
| envelope KWK under K_mw | `01017614b7d76f52d1a0fbd2299ee87b3ac54000d93a0b9a73b07151fcca76e53d94d458583c1e9e012ba35c38d5023aae6a2fab369e007273298558513fd30cb7cb57ef2ffe18e7931c53f120c4b223d2b4526b` |
| envelope FK under KWK | `0104f11f697470f59679fa2294223bae52cd4000a7d79b9971b751f4048a96b74ae41e2f5d2ca92750ef2b3b732c1714d705a675d7a0f10283ffd3a95a45dad3768582c67283c799ae55b9fd8d5684bcb35bb8b8` |
| envelope RK under KWK | `0106f11f697470f59679fa2294223bae52cd40009cab90a76f09514cc0cbc9713a516f12470584239e7c0702a63c4de1adfe146bfc0413330f3b724ade21506857c85af97be734dee47f2e1f1b5c8bf75baf5c53` |
| manifest (epoch 1, no retired ids, KWK + FK) MAC | `b1e621dcef08ec41607f045a18e1d345c3a5a10235d73ecbb757907b4827080b` |
| descriptor (sid above, kind 1, version 3, the sealed generation above) MAC | `d9cff1271b174d9e23ad93253030e9438c64226d3f2ceff045b8134cfcf16716` |
| index `WTI1` (kind 1, data_count 2, entries (0, 0, 96) and (1, 7, 128), whole file) | `5754493101010000101112131415161718191a1b1c1d1e1f020000000000000002000000000000000000000000000000600000000000000001000000070000000000000080000000000000004d1d98fab4e55f31a7430c27fafb843ac8aeaeb6869afbff8be106b89cbe86e9` |
| portable KEK `HKDF(MK, "wt/v1/portable")` | `8cf0b68c716729fd2f2861bf8232e1411b37dc6eec228c11cba070073072e309` |
| `WTS1` container (§12.10; SNK = `c0c1…df`, CK = `e0e1…ff`, MK and installation id above, created above, epoch 1, local + portable, plaintext `"hello"`; asserted in `tests/snapshot_test.py` `V_HELLO`) | `5754533101030000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00748d00a2010000010000000000000052062057e5bbb03e34bb12c0d05de4340100000001ed9b1d5549111099b6ed05e8bfca4f01400026fb1d7fa012d28c4c5427d09944e1fe698511c3c9c10b25e9d3e14464345fc93946edfef0bff8ec4f7b57cbeca807f6990734678749226331d245a7c94f9b9602bd94d0405378ffd3483fbc61aeb726b04000d078ded7e9a4c9494594450817cf72703278eb90a778effd81bd782c2675d36374f0d948bcea715e31fb16d4e5d5feac48077dc11ced6e0250c07656e5edfeed2c19853094b2dfe59e48df9db07f26fd87f554dcae070f090acbdb32e522dca80015000000a57126689e1a2bfed1114598dc410836ab394337a0012000000015adc832ed8bcdf93ea3b74295134b8817cba9764076dfea902388a32d8c32d8` |
| `WTBK2` archive (§12.10.1; passphrase `"correct horse battery staple"`, salt `000102…0f`, nonce prefix `f0f1…f7`, log2_n 15, r 8, p 1, plaintext `"hello"`, unpacked_len 10240; asserted in `tests/snapshot_test.py` `V_WTBK2`) | `5754424b3201010f08011401000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f705000000000000000028000000000000000000006f879dccc79bf7cac9f88138ec8481e1847f42d8b7aad2d37eb78009b94c818993ac6db5c855d1971ac4d8e9a6f1b4788470ce0776` |

The manifest and descriptor bytes in full are in `tests/keyring_test.py` (`V_MANIFEST`, `V_DESC`).

## Appendix: Test vectors (v2, compressed records, §12.11.14)

Asserted in `tests/txformat_test.py` (`V2_*`). Same inputs as v1 (RK, gen_id, sid, created, kind
1, DATA 0 = `"hello\r\n"`, DATA 1 = `"$ ls\r\n"`), header `ver = 2`. The deflate bytes `z` are one
valid encoding (zlib 1.3, level 6, raw, `Z_SYNC_FLUSH`), not normative: a writer whose zlib emits
other valid bytes produces other records, and the test then checks only that the reader decodes
these.

| Value | Bytes |
|---|---|
| header ‖ hdr_mac | `5754583102010000101112131415161718191a1b1c1d1e1f00112233445566778899aabbccddeeff00748d00a201000000000000000000000000000000000000dda37ab88527feb900800c264bee47f9ae79f022ba61d8b3ce05aea584fb31e7` |
| z of DATA 0 (seq 0, new context) | `ca48cdc9c9e7e502000000ffff` |
| z of DATA 1 (same context) | `5251c829e6e502000000ffff` |
| ZSTART seq 0 (plaintext `07000000` ‖ z0) | `0311000000000000001758e319d5f8a4775ec94fccae0688673cb85e492f82b4c6c2f883a643d76e12f0` |
| ZCONT seq 1 (plaintext `06000000` ‖ z1) | `041000000001000000748e1947fab51f3bace0012ab87070c690dad18b9389712dff3a700b0e2b5af0` |
| SEAL seq 2 (count 2, plain_len 13) | `023000000002000000ecf2a2207beb5e68abd6e36b09d2357ad3da2733712fa18e39c627b63c5e20d8a67b3c1f05fcb3b7eee7d733e5e0a56858543e78cf7f6d64a7c5f820a938c43a` |
| index `WTI1` ver 2 (kind 1, data_count 2, entry (0, 0, 96), whole file) | `5754493102010000101112131415161718191a1b1c1d1e1f020000000000000001000000000000000000000000000000600000000000000049d125530ea11ec7d6e08a784a97b75ce7803fb8b5534e54de6fd37eb69177fb` |
| descriptor generation state byte (sealed, version 2) | `12` |

## Appendix: Test vectors (v3, backup sets, §12.10.2)

Computed by an independent reference implementation of the §12.10.2 text (Python `hashlib.scrypt` +
`cryptography` HKDF / AES-GCM, not `wtbk.py`), which also reproduces the `WTBK2` vector of the
appendix v1 byte for byte. The implementation asserts them in `tests/backupset_test.py` (phase 1);
a change to any byte is a change of the format. All values hex. **Fixture-only:** the index and the
bundle reuse one deterministic salt and nonce prefix so each sample stands alone; a writer draws
fresh ones per file.

Inputs: passphrase `"correct horse battery staple"`; log2_n 15, r 8, p 1; salt `000102…0f`;
set_id `101112…1f`; installation id `a0a1…af`; created 1795305600000 ms; run_id `404142…4f`; seq 1.
Object: gen_id `101112…1f`, obj_salt `303132…3f`, plaintext = the v1 sealed generation of the
appendix v1 (header ‖ hdr_mac ‖ DATA 0 ‖ DATA 1 ‖ SEAL, 232 B, SHA-256
`a4b807ea612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354`). Index and bundle: WTBK2 salt `000102…0f`, nonce prefix `f0f1…f7`; WTS1 bytes =
`"hello"` (wts_len 5), index unpacked_len 10240, directory = the one object above. These samples
prove the framing, not restorability: the authenticated `wts-content-3` bundle fixture for the
materialization gate comes from the phase-3 writer.

| Value | Bytes |
|---|---|
| `K_set` | `7a8e34241db898d59175c696538c417467a975ffe569068425f16188d3159c58` |
| `SET` (WTBS1, whole file, 100 B) | `575442533101010f08010000101112131415161718191a1b1c1d1e1fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf00748d00a2010000000102030405060708090a0b0c0d0e0f78a825b1a51cecce50a5d59d3cf13cdbd0cb509eb6ced093edfaa735785ffa22` |
| `K_obj` | `2d05c71d917378d561f8e272489215ab1863f3e03013f2f9d8db282b2c610bc1` |
| WTBO1 header ‖ hdr_mac (128 B) | `5754424f31011400101112131415161718191a1b1c1d1e1f101112131415161718191a1b1c1d1e1fa4b807ea612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354e800000000000000303132333435363738393a3b3c3d3e3f5827f0993764fb441a3797345adca85b257ef72fff5af1ea76c1864fe6437c09` |
| WTBO1 object (whole file, 376 B) | `5754424f31011400101112131415161718191a1b1c1d1e1f101112131415161718191a1b1c1d1e1fa4b807ea612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354e800000000000000303132333435363738393a3b3c3d3e3f5827f0993764fb441a3797345adca85b257ef72fff5af1ea76c1864fe6437c099046423702d3e8eb0cc75b94dec20d1fd482f641d74444076b17bb543d6cf3d5f0c461910cb95d1b7d21bbf35f2b73c2d70c83513a6c44e03238fed05be0c287661d32e7210822a7b0db74e393207451e725b08b6754831e64d45d0bc1631105d42e8d7f33eacb447306c2b85d93dba998483ee4b3bcea0eedd13157e672c63072daa6109953ae38662a6f13f4e981239f783ddba95624669d165c7f4804841238b3d90c7eb834be6543414cee52e3e4136a4191abf00f85b10ff939e2c0304674f9d9b81255f0cb4aa35a6a8a52048c6558340bc43b8a87330254cc5500efe4061d8f212224545856fcbff1221e5fe8b055a4fe4242c5ec` |
| WTBM1 prefix (68 B header + one entry, 124 B) | `5754424d31010000101112131415161718191a1b1c1d1e1f404142434445464748494a4b4c4d4e4f010000000000000000748d00a2010000050000000000000001000000101112131415161718191a1b1c1d1e1fa4b807ea612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354e800000000000000` |
| index `.wtbi` (WTBK2 `content = 2`, plaintext = prefix ‖ `"hello"`, whole file, 233 B) | `5754424b3201010f08011402000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f78100000000000000002800000000000000000000feadef8c03206624e1c89db63ce98941f13bf6056600f4364d965a0e6ff17d3bac9d439496a9bb2c3626d052f5fcfe27232b3eeb385efcc7e51d6bf3e913f8c7d5cf71b6cb21fd394468a2e6c1e1798900c09b29dfe0f76ffffb6cb43980debda352a3e0cea8fbdeccd6c069688021fdf3e1c896891942eb00bc7bc589a3f919ac69fda5f9c8ba15abbfd242e5704a7be08baff72a0fd8a4fa295b5760f397f43b94a1d0aa0659a80dcd0e242eac3da91b` |
| SHA-256 of the index | `187643ca3aa939fc9beae655f735d5dd430b1c26e3d4bf801013dc0af705ca4d` |
| bundle (WTBK2 `content = 3`, plaintext = prefix ‖ `"hello"` ‖ the generation): header ‖ header MAC | `5754424b3201010f08011403000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f76901000000000000e82800000000000000000000d2098ab5ae81754a9059e8ecdaa22b17296444f2b7f9be3846ea55ed05719941` |
| bundle: length, SHA-256 of the whole file | 465 B, `ee7005692792cccf0092da801010ff2ba1b91d7d3108606b73918be7beb5594b` |

Negative vectors (each refused with nothing written; reasons as the phase-1 codes):

- the WTBO1 object above with its only chunk sealed `final = 0`: same length (376 B),
  last 32 bytes `330254cc5500efe4061d8f21222454584dc17124aff774d977c8ba817f40e5bf` → `bad-chunk`;
- the object above under a `SET` with another set_id (the K_obj info changes) → header MAC;
- each label swapped for another role's (`wtbs-hdr`, `wtbo-hdr`, `wtbk2-hdr`) → MAC;
- `SET` with log2_n 21, r = 0, p = 5, or 128·r·N over 256 MiB → `bad-kdf-params` before the KDF;
- a prefix with `count` = 2^20 + 1, unsorted or duplicate gens, or plain_len ≠ 68 + 56·count +
  wts_len (+ Σ plain_len for a bundle) → refused before the WTS1 is read;
- a bundle with `wts_len` ± 1, one byte after the last object, or a valid prefix followed by
  another bundle's bytes → refused (substream, `finish()`, pinned digest);
- WTBO1 with plain_len 2^52, or a file length ≠ 128 + L + 16·n → refused before any chunk;
- `content = 2` or `3` to any content-1 reader, `content = 2` to the bundle route, `content = 1`
  to the set reader → `bad-content-type` before the KDF.
