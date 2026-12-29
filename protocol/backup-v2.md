# Threshold backup recovery

The native [version 2 device](../crypto/core/src/scenario/vault/backup/threshold.rs) separates automated capture from recovery. Use the matching server checkout's `recovery/managed.md` for the operator workflow, scheduled polling and PostgreSQL exercise. The [version 1](backup-v1.md) format remains available for previously issued packages. This protocol requires a new full backup.

## Trust and policy

Provision independent member vaults for the backup writer, restore destination, exercise destination and each administrator. Use the [version 1 setup](backup-v1.md#establish-a-recovery-identity) separately for each. Export each public contact with `managed.py contact` using an independently authenticated device pin.

The pinned policy contains the threshold, the three role contacts and an ordered administrator roster. Each administrator has a person UUID and a device contact. The native implementation requires 2–12 distinct administrators, a threshold of 2 through the roster size, and different signing and encryption keys across all positions. The customer is responsible for authenticating the mapping of one person to one UUID. The roster is offline and does not consult Keycloak.

The current profile applies one policy to the whole database. Preserve the relevant policy, device vaults and credentials for the lifetime of the backup. The migration workflow below re-seals the active chain for a new roster. Changing a roster cannot recall an administrator's older shares.

## Package and contributions

1. The writer derives the scope fingerprint from the profile `envarin.poc/backup-v2`, deployment UUID, preceding package digest or `initial`, and the complete local policy. It seals the database payload using the existing authenticated content primitive and a fresh key.
2. The writer uses the existing `vsss-rs` GF(256) sharing implementation to split that key. Each position receives one independent X-Wing HPKE envelope authenticated to its slot and the encrypted package. The writer dual-signs the content commitment and all envelopes. There is no writer recovery envelope.
3. An administrator verifies the chain, independently confirmed checkpoint and policy, opens one slot, checks its share identifier, then re-encrypts the share to the named destination. Both signatures cover the new envelope and a context including the package, request UUID, purpose, checkpoint digest, issue time, expiry and slot. The validity window is at most 24 hours.
4. The destination requires a quorum of distinct, valid slots for every package. It checks both signatures and the inner share identifiers before combining shares and opening the authenticated payload. An exercise contribution targets the exercise device. It cannot authorize the normal restore operation. The management register records consumption before database mutation.
5. Expiration uses a separate signed statement for each package. Administrators do not unwrap a share for expiration. The storage operator can check the quorum using public keys alone.

## Boundaries

The writer processes the source rows and the fresh key while creating a backup. A compromised writer could retain those inputs. After capture, the intended writer catalog only contains fingerprints and continuity metadata, encrypted separately using the single-device format. The restore and exercise hosts reconstruct database data in memory. Treat both as sensitive. Existing configuration ciphertext remains encrypted.

The register, policy distribution, clock, executable and destination host belong to the customer trust boundary. Expiry and single use rely on the trusted executable and register. A malicious authorized destination could retain data. Rolling back all independent checkpoint evidence can hide a stale chain. The proof of concept does not provide non-disclosing reconstruction, online roster revocation, hardware-backed custody or continuous replication.

## Key epochs and migration

The original v2 policy omits both `epoch` and `suite`. This is epoch zero with AES-256-GCM recipient encryption. The next policy adds a positive integer epoch and either `aes256` or `chacha20`. The latter selects ChaCha20-Poly1305 for the HPKE AEAD. Both use X-Wing and HKDF-SHA256. Bulk encryption remains AES-256-GCM. The single-device writer catalog and the Ed25519 plus ML-DSA-65 signature profile stay unchanged. No suite negotiation or fallback occurs.

1. `v2-transition` checks the pinned current policy and successor before collecting votes. Advance exactly one epoch, replace every writer key component and keep or raise the threshold. Unchanged devices must retain their role and person. Changing an administrator's device requires fresh keys. The profile forbids switching back to AES after migration.
2. A `rotate` request embeds the complete successor in the signed contribution context. Current custodians open the original deposits with the current suite and address their contributions to the incoming writer using the proposed suite. Ordinary `v2-open` rejects rotation requests.
3. `v2-migrate` verifies the original signatures, current quorum and incoming writer. The native process opens one package in memory and emits only a freshly sealed replacement. Each package gets a new content key, shares and recipient envelopes, plus a signature over the new commitment. Rebuild the parent chain in order. The incoming writer is a trusted recovery destination during this step.
4. The successor quorum authorizes an isolated exercise against the new checkpoint. The exercise host signs an encrypted change-detection catalog using `v2-receipt`. The incoming writer verifies the signature, policy, checkpoint and exercise request using `v2-catalog` and stores a locally sealed catalog. The trusted manager checks the database result and publishes the head. This signature authenticates the exercise host's statement. It cannot prove the behavior of a malicious host.

Compromise reports, cancellation, timer state, incident exclusions and retirement of previously used key components are enforced by the customer manager and protected register. Preserve an independent digest across activation. No rotation can revoke copied material, erase earlier packages or prevent a previously authorized quorum from using its old credentials offline.
