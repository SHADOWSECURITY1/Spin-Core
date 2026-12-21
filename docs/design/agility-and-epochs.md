# Crypto agility and key epochs (0.20)

Two controls for the day something SPIN relies on can no longer be trusted: an algorithm, or a set of keys.

## 1. Agility: retiring an algorithm is a configuration change

Everything SPIN signs or seals names the algorithm it used:

| Thing | Where the name is | Choices today |
|---|---|---|
| Device keys (customers, agents, readers, authorities) | `scheme` on the enrolled key | `ed25519`, `hybrid-ed25519-mldsa65`, `webauthn-es256`, `ecdsa-p256` |
| Sealed records | `suite` on the record, bound into the wrapped record key | `aes256gcm-pad256` (default), `xchacha20poly1305-pad256`, `aes256gcm` (old, unpadded) |
| Record key delivery | the kind of device key in the mandate (`readerBoxKey`) | `x25519-mlkem768` (default), `x25519` |
| Wrapped record keys | `kekId` on the record | whatever the keyring is (KMS, HSM) |
| Card-number fingerprints | the `d1:` prefix | one |

One `CryptoPolicy` (`src/policy.ts`) lists what a deployment accepts. `PayEnvelopeService` and `DataKeyService` check it before anything else and refuse with `algorithm_retired`. `retire(policy, newId, {...})` returns a copy with algorithms removed.

Moving data off a retired algorithm:

- **Record cipher**: `DataKeyService.reseal(record)` encrypts the record again with the policy's current suite and a new key. The plaintext exists only inside the key service while it does.
- **Wrapping key**: `dataKeyringSet(current, ...previous)` plus `DataKeyService.rewrap(record)` wraps each record key under the new wrapping key without touching the record.
- **Signature scheme**: devices enroll a new key; mandates are signed again.

A record's suite is bound into its wrapped key, so someone who can write to the database can't relabel a record to get past the policy: the key fails to unwrap.

`xchacha20poly1305-pad256` is there so the second cipher is real and tested, not a plan.

## 2. Key epochs: void everything issued before now

An epoch (`src/epoch.ts`) is a counter that only goes up, with the moment it last went up. `advanceEpoch(by, reason)` on either service voids, at once:

| Service | Voided | Refusal |
|---|---|---|
| SPIN Pay | Every card number created before that moment | `REVOKED` |
| SPIN Pay | Every AI-agent mandate stored before that moment | `mandate_invalid` |
| SPIN Pay | Receipts issued before it, for verifiers that pass `notBefore` | `verifyReceipt` returns null |
| Envelope for Data | Every read mandate signed for an earlier epoch (`epoch` is part of what the authority signs) | `epoch_revoked` |

People then approve again on their devices. Nothing has to be found and revoked one by one.

Rollback: the epoch lives in an append-only store, and the services also take an `epochFloor` from configuration. After an advance, set the floor (`formatEpochFloor`, `parseEpochFloor`). Restoring an old database, or editing the epoch table, then can't bring voided approvals back. In Envelope for Data the advance is also written to the hash-chained audit log.

## What these do not do

- **Data already copied stays copied.** Resealing protects the database from now on. If a cipher is broken later, a copy stolen earlier under that cipher is readable. That is the record now, decrypt later problem; the defense is choosing conservative algorithms today (AES-256, hybrid key delivery), not rotation.
- **An epoch advance doesn't remove a compromised signer.** If an authority's device is stolen, also remove that key from the key service's configured authorities; otherwise the thief signs new mandates for the new epoch. Same for a customer's device: revoke the device.
- **A person's one-off payment approval isn't a standing grant**, so an epoch advance doesn't void approvals signed in the last few minutes. They expire within the hour and are single-use.
- **Signatures on passkeys can't be made post-quantum by SPIN.** `hybrid-ed25519-mldsa65` covers app-held keys; passkeys wait on phone and browser makers.
- **Receipts are HMAC (HS256)** and the card-number derivation is HMAC; both hold up against quantum attack, and neither is switchable by policy yet.
