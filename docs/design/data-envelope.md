# SPIN Envelope for Data

Goal: a stolen copy of a database is worthless, and a compromised reader can
read only a little, slowly, and on the record.

Prompted by the BOSSAI campaign (Acronis TRU, Nov 2026): one operator with AI
agents took patient records from an open port, account tables through SQL
injection, and admin access through default passwords and a key left in page
code. Every loss was either a secret that worked for whoever held it, or a
database that handed readable rows to whoever reached it.

## Pieces

| Piece | What it does |
|---|---|
| Sealed record | Value encrypted with a random per-record key (AES-256-GCM). Collection and row id are bound in, so values can't be swapped or moved. |
| Data keyring | Wraps record keys. Lives in KMS/HSM with the key service; never in the app or database. |
| Read mandate | Signed by a configured authority. Names the reader, pins their device key by fingerprint, lists collections and purposes, caps reads per hour and per day, expires. |
| Read request | One record, one purpose, signed by the reader's device, fresh, single use. |
| Key service | The only place a record key is unwrapped. Checks all of the above, then decoys, then budget. Audits every decision. |
| Decoys | Rows no real workflow reads. Touching one freezes the reader and alerts. |

## Red-team pass 4 (0.16)

| Attack | Rule now |
|---|---|
| Take over an approver's iCloud or Google account; their synced passkey comes along | Authorities must sign with a passkey that can't sync (the passkey's "backup eligible" flag), or a hardware key. `allowSyncedAuthorityPasskeys` opts out, deliberately. |
| Same, for a reader with high limits | Readers above `deviceBoundAbovePerHour` (default 20 an hour) must use a non-syncing passkey or an app key. |
| Phish one approver into granting a huge limit | Mandates above `twoPersonAbovePerHour` (default 50 an hour) need a second authority, who must be a different person. |
| Emergency ("break glass") access that becomes a permanent back door | `emergency` mandates need two authorities, a `validFrom`, last at most 4 hours, and every read raises `break_glass_read`. |
| A hacked app server quietly collecting what staff read | Record keys are released only sealed to the reader's device key (`readerBoxKey`), bound to the record and reader. The relay sees ciphertext. `requireDeviceDelivery: false` is for readers that are themselves trusted servers. |
| Reads at 3 a.m. from a stolen login | Optional `activeHours`; outside them, refused and alerted. |
| An extraction run working through the hourly limit | `limit_reached` alert, once per mandate per hour. |

## Red-team pass 5 (0.17)

| Attack | Rule now |
|---|---|
| Someone with write access to the key service's database deletes or edits log entries | The audit log is a SHA-256 hash chain; `verifyAuditChain()` finds the first broken entry. Keep a copy of the latest hash outside the database to catch the newest entries being cut off. |
| Same, quietly unfreezing a reader or un-revoking a mandate | Revocations and unfreezes go through the key service (`revokeMandate`, `unfreezeReader`) and are logged. `frozenByAudit()` lists readers the log says are frozen, to compare with the store. |
| Ciphertext length reveals the record's size | Records are padded to 256-byte blocks before encryption (`padded: true`, its own label so the flag can't be flipped). Older records still open. |
| Row ids are medical record numbers | `opaqueRecordId(secret, collection, naturalId)`: a stable HMAC id that reveals nothing without the secret. |

## Record now, decrypt later (0.19)

An attacker can record traffic today and wait for a quantum computer that breaks X25519. What that would and wouldn't open:

| Stored or sent | Protected by | A future quantum computer |
|---|---|---|
| Records in the database | AES-256-GCM, a key per record | No practical attack. |
| Record keys in the database | Wrapped by the keyring (AES-256, KMS or HSM) | No practical attack. |
| Record keys delivered to a reader's device | Was X25519 alone. Now X25519 and ML-KEM-768 (FIPS 203) together | Was open to it. Now needs both broken. |
| Signatures on mandates, requests and approvals (Ed25519, P-256) | Checked at the time, with freshness and single-use nonces | Can't forge the past. A live risk only once such a computer exists; signature schemes will need replacing before then. |

Rules:

- `newBoxKeyPair()` makes a hybrid key. Both shared secrets go through HKDF-SHA256, with the sender's ephemeral key, the ML-KEM ciphertext and the reader's whole public key bound in.
- The key service refuses a mandate whose `readerBoxKey` is X25519 only. `allowClassicalDelivery: true` keeps devices enrolled before 0.19 working until they re-enroll; `newClassicalBoxKeyPair()` exists for that case.
- A device holding a hybrid key refuses an X25519-only delivery, so a relay can't downgrade it.
- A hybrid delivery is about 1.6 KB instead of 123 bytes.

Out of scope here: the TLS connection itself, which the host and CDN decide.

Not done: an alert on a reader's first reads from a new device. Limits, hours and decoys cover the extraction case; this would add earlier warning.

### Decoys that blend in

A decoy only catches an attacker who can't tell it apart from a real row:

- Same id format and range as real rows (not "decoy-1", not the first rows of the table).
- Plausible content of normal length, sealed exactly like real rows.
- Spread at random through the table, a few percent of rows, and changed over time.
- Never referenced by any real workflow, so a request for one has no innocent explanation.
- They don't catch a targeted thief who reads only rows they have a reason to; the read limits and alerts cover that.

## Who can do what after a breach

| Attacker has | Result |
|---|---|
| Database, backups, audit log | Ciphertext only. |
| App server (can call the key service, replay what it relayed) | Nothing: requests need a reader's device signature; replays and retargeted requests are refused. |
| Write access to the key service's tables | Can't add a reader, swap a key or forge a mandate: authorities are configuration and mandates pin keys. Could undo revocations, freezes and read counts, so keep that store on the key service's own database. |
| The app server, watching staff read for months | Ciphertext: record keys are sealed to each reader's device. |
| A reader's unlocked device | At most the mandate's hourly budget, for the mandate's collections and purposes, until a decoy freezes it. Every read logged. |
| A reader's screen | What they're allowed to see. Nothing removes this; budgets bound it. |

## Not done yet

- Anomaly detection beyond limits and hours (unusual volume for this reader, a new device's first reads).
- Per-reader marking of the plaintext itself (trace ids are in the audit, not
  in the data).
- "Answers instead of data" (signed yes/no claims instead of records).
- Search and analytics over sealed fields.
- A Postgres store and a hosted key service; SPIN Pay integration and a demo.
- Lost-device recovery for readers (re-enrollment needs an authority-signed
  mandate for the new key; that path should get its own review).
