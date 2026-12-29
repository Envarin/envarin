# Threshold backup recovery

The native [version 2 device](../crypto/core/src/scenario/vault/backup/threshold.rs) separates automated capture from recovery. Use the matching server checkout's `recovery/managed.md` for the operator workflow, scheduled polling and PostgreSQL exercise. The [version 1](backup-v1.md) format remains available for previously issued packages. This protocol requires a new full backup.

## Trust and policy

Provision independent member vaults for the backup writer, restore destination, exercise destination and each administrator. Use the [version 1 setup](backup-v1.md#establish-a-recovery-identity) separately for each. Export each public contact with `managed.py contact` using an independently authenticated device pin.

The pinned policy contains the threshold, the three role contacts and an ordered administrator roster. Each administrator has a person UUID and a device contact. The native implementation requires 2–12 distinct administrators, a threshold of 2 through the roster size, and different signing and encryption keys across all positions. The customer is responsible for authenticating the mapping of one person to one UUID. The roster is offline and does not consult Keycloak.

The current profile applies one policy to the whole database. Preserve the relevant policy, device vaults and credentials for the lifetime of the backup. A new roster starts a new chain. Changing a roster cannot recall an administrator's older shares.

## Package and contributions

1. The writer derives the scope fingerprint from the profile `envarin.poc/backup-v2`, deployment UUID, preceding package digest or `initial`, and the complete local policy. It seals the database payload using the existing authenticated content primitive and a fresh key.
2. The writer uses the existing `vsss-rs` GF(256) sharing implementation to split that key. Each position receives one independent X-Wing HPKE envelope authenticated to its slot and the encrypted package. The writer dual-signs the content commitment and all envelopes. There is no writer recovery envelope.
3. An administrator verifies the chain, independently confirmed checkpoint and policy, opens one slot, checks its share identifier, then re-encrypts the share to the named destination. Both signatures cover the new envelope and a context including the package, request UUID, purpose, checkpoint digest, issue time, expiry and slot. The validity window is at most 24 hours.
4. The destination requires a quorum of distinct, valid slots for every package. It checks both signatures and the inner share identifiers before combining shares and opening the authenticated payload. An exercise contribution targets the exercise device. It cannot authorize the normal restore operation. The management register records consumption before database mutation.
5. Expiration uses a separate signed statement for each package. Administrators do not unwrap a share for expiration. The storage operator can check the quorum using public keys alone.

## Boundaries

The writer processes the source rows and the fresh key while creating a backup. A compromised writer could retain those inputs. After capture, the intended writer catalog only contains fingerprints and continuity metadata, encrypted separately using the single-device format. The restore and exercise hosts reconstruct database data in memory. Treat both as sensitive. Existing configuration ciphertext remains encrypted.

The register, policy distribution, clock, executable and destination host belong to the customer trust boundary. Expiry and single use rely on the trusted executable and register. A malicious authorized destination could retain data. Rolling back all independent checkpoint evidence can hide a stale chain. The proof of concept does not provide non-disclosing reconstruction, online roster revocation, hardware-backed custody or continuous replication.
