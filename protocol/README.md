# Restricted grant experiment v1

The [independent-device scenario](independent-devices.md) separately tests a keyless storage process, mandatory dual signatures, independent custodians and a staged signature migration. Results and limitations below apply to the cross-platform fixture.

**Synthetic data only.** This is an interoperability experiment with a single implementation. The fixture is public and the three clients use the same Rust engine. A separate [Python verifier](wire.md) checks public transcripts and signatures. Encryption and decryption still share one provider across the three clients.

## What to inspect

Run [the commands in the repository README](../README.md) with [restricted-v1.json](fixtures/restricted-v1.json). The fixture defines an expected grant and a separate comparison baseline. The sender and receiver always check these fixed scopes.

| Consumer | Allowed | Negative check |
|---|---|---|
| Deployment | Production entry `a`, revision 2, both name and value | Try both granted keys against all excluded fields, including the other field of the same record, the earlier revision, staging and production entry `b` |
| Developer | Whether the committed staging and production values differ | Try opening each deployment envelope with the developer key. No caller-supplied comparison candidate is accepted |
| Storage | Signed revision and grant, ciphertexts, public routing data | Scan serialized stores for every synthetic plaintext name and value. No API exports a content key or a private key |

The developer result is one encrypted byte, independent of the answer. The holder compares two decrypted values locally. No reusable comparison token or comparison key is sent to storage. The experiment exposes record counts, scope identifiers, revisions, ciphertext lengths and linkable public fingerprints. The synthetic names and values are also in the executable as test inputs.

## Flow and trust assumptions

1. Each ephemeral peer signs a directory containing separate writer, approver, owner, deployment and developer public keys. The caller must provide the expected identity fingerprint. The in-memory demo and the loopback test broker simulate this trusted channel.
2. The writer uses fresh AES-256-GCM keys and 96-bit random nonces for each record's name and value. It wraps each key separately for an owner device and a recovery device. The field context includes the profile, project, epoch, sender, scope and field type. The grant binds the target separately so an invitation can reuse the encrypted revision.
3. The writer signs the revision. The approver signs its digest and author signature. The holder opens both routes for every field, checks that their keys agree and authenticates the ciphertext before provisioning. The owner signs the deployment envelopes and comparison together with the revision digest and approval.
4. For a new invitation, the issuing session checks the target directory and the original publication receipt against its active state. It rewraps the allowed field keys and encrypts the comparison for the new target. Each recipient gets its own grant and receipt. The signed revision, writer signature and approval stay byte-for-byte unchanged. Publishing a fresh revision invalidates the previous invitation source.
5. The receiver checks the source directory, fixture layout, expected profile, identities, signatures, externally supplied current receipt and allowed scope before opening the grant. It returns a redacted report. Replacing both the store and the trusted receipt with old versions is outside this test.
6. The Dart API closes its Rust handles after each run. The temporary recovery key is dropped after publication. The owner key stays in the issuing process until a new publication replaces it or the session closes. A captured store is useful for inspection only. Persistent custody, secure erasure across every library and independent backup restoration have yet to be demonstrated.

**Roles share a process.** The writer helper receives public keys and the approver signs without needing an unwrap key. The harness still holds several authorities in one process, including both recovery routes. Separate users, independent device certification, offline manual enrollment and restoring a holder after process exit remain open.

## Experimental profile

`envarin.poc/1/xwing-hkdf256-aes256gcm-ed25519` is the only accepted profile. Implementation details live in [the engine](../crypto/core/src/experiment.rs) and [the library adapters](../crypto/core/src/primitives.rs). Exact package resolutions are in [Cargo.lock](../Cargo.lock) and the Dart pubspec lockfiles.

- HPKE base mode uses `hpke 0.15.3`, X-Wing (`x-wing 0.1.1`, X25519 and ML-KEM-768), HKDF-SHA-256 and AES-256-GCM. The [provider README](https://docs.rs/crate/hpke/0.15.3) references [X-Wing draft 10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10). Its [X-Wing adapter](https://docs.rs/hpke/0.15.3/src/hpke/kem/xwing.rs.html) cites [HPKE PQ draft 03](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-03) for KEM ID `0x647a`. Compatibility with other revisions is untested.
- Content uses `aes-gcm 0.11.1`. Signatures use `ed25519-dalek 2.2.0` with strict verification. Ed25519 is a classical signature scheme. The full protocol has no post-quantum security claim.
- `getrandom` supplies native and browser randomness and seeds a fresh ChaCha20 RNG for provider calls. The release bridge has no deterministic fallback. The alternate HPKE AEAD is test-only. The native quorum experiment also uses `vsss-rs 6.0.1` outside the shared bridge.
- Signatures cover typed JSON serialized by the Rust implementation in declaration order. Digests use Base64 of SHA-256 over this serialization. Consumers must deserialize to the same types before verification. Arbitrary JSON reserialization is insufficient. The [wire profile](wire.md) defines the signed order and links the frozen transcript.
- Native Dart uses a small C ABI. Browser Dart loads wasm-bindgen 0.2.131 output. Incoming JSON operations are limited to 512 KiB at Rust dispatch. The bridge exposes only `enroll`, `publish`, `invite` and `consume`.

## Test record

Tested on macOS Apple silicon with Rust 1.95.0, Flutter 3.47.2 and Dart 3.13.2. The [matrix](../scripts/matrix.py) uses a temporary loopback broker for enrollment, signed stores, receipts and redacted pass metadata. Each peer verifies locally. Each cell covers reuse of the approved revision, a successful exchange and rejection of a wrong enrollment pin, obsolete invitation source, stale publication and substituted approval.

| Producer → consumer | Dart VM | Flutter native test shell | Flutter Chrome with Rust Wasm |
|---|---|---|---|
| Dart VM | Pass | Pass | Pass |
| Flutter native test shell | Pass | Pass | Pass |
| Flutter Chrome with Rust Wasm | Pass | Pass | Pass |

A four-record store was about 32.4 kB. The Dart VM peer runs the shared test driver. The actual CLI command and Flutter lab are checked separately. The packaged macOS release runs a self-test with the development library path unset. The Flutter widget test executes the button twice on a narrow screen. Running two Flutter test shells originally caused competing asset builds. Disabling test assets for these non-UI peers fixed the conflict.

| Scenario | Evidence | Still open |
|---|---|---|
| AC-02, AC-03, AC-23 | Scoped decryption, protected names, comparison-only result, writer uses public targets, no arbitrary compare operation | Isolate writer and approver, real reference graph, API and export behavior, service tokens and revocation enforcement |
| AC-12 | Nine ordered pairs, Rust tests for unknown profile, changed epoch, record and envelope substitution, simulated entropy failure | Independent providers, OS and browser entropy fault injection, more platforms and Agent |
| AC-13, AC-19, AC-21 | One-of-three test envelopes, three-of-five owner recovery, too few, repeated, retired and unknown slots rejected. Missing or incorrect recovery material fails checks | Trusted roster simulated. Key reconstruction occurs in a single test process. See the separate [native standby](recovery-and-identity.md) for custodian non-disclosure. Independent coverage proof and incident handling remain open |
| AC-14 | [Witnessed audit streams](audit-v1.md), signed fork comparison, stale checkpoints, [retention, holds and archive verification](audit-retention.md), [encrypted database restoration](backup-v1.md) and [threshold backup custody](backup-v2.md) | Independent archival operations and external review |
| AC-17, AC-18 | Fresh identities, invalidated handles, pinned directory, scoped grant and distinct signing keys | Organization switching, person matching, temporary sessions, certificate history and independent device approval |
| AC-25 | Rotated keys exclude a removed device from later data. Earlier cached data remains readable. A staged change to ChaCha20-Poly1305 for HPKE preserves the old recovery path during interruption | Persistent migration state, mandatory approvals, complete coverage reporting, historical recovery and downgrade policy |
| AC-20, AC-22, AC-24 | Deferred | Personal recovery, retention and restore, modular Agent |

Before customer use, obtain independent protocol and implementation review. The native CLI separately exercises dual signatures and password-protected keys. Further work includes scoped HMAC comparisons, independent operational custody, provisioning performance and a second encryption provider.
