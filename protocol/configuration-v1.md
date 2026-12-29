# Encrypted configuration sets v1

This native CLI experiment extends [project provisioning](project-v1.md). Run the matching Community server's `examples/lab/configuration.md` walkthrough with synthetic data. Provisioning establishes a verified recipient. Each set requires a separate explicit grant.

## Who gets what

The [Rust engine](../crypto/core/src/scenario/project/configuration.rs) encrypts each full revision to its creator's device. The owner can reopen the base or any environment across restarts. PostgreSQL holds the ciphertext. The [Dart CLI](../apps/cli/lib/configuration.dart) sends signed encrypted packets and routing metadata to the API. Input prompts, decrypted views and review results stay on the local machine.

A set contains an encrypted title and up to 256 entries. A random 128-bit identifier stays stable through renames. Names are unique within the set and follow `[A-Za-z_][A-Za-z_0-9]{0,127}`. An entry has a fixed kind, optional base value and declarations keyed by environment UUID.

| Declaration | Configuration | Secret |
|---|---|---|
| None | Use the base if present | Unset |
| Inherit | Use the base | Use the base |
| Override | Use the exact replacement, including an empty string | Same |
| Exclude | Omit | Omit |

Inheritance follows subsequent base changes. The owner sees unset and excluded entries to manage them. A recipient gets a separately sealed view with only the effective entries allowed by the grant. It omits the set title, all other environments and the base document. Disclosing a name or value always requires explicit access. The recipient can retain whatever its device can open.

| Right | Effect for this set and the invitation's environment |
|---|---|
| `config.read` | Read configuration names and values |
| `secret.name` | Read secret names, IDs and origins |
| `secret.read` | Read secret names, IDs, origins and values |
| `export` | Create or compare a complete [deployment file](deployment-v1.md). Requires both `config.read` and `secret.read` |
| `config.write` | Propose an environment override for an existing configuration ID |
| `secret.write` | Propose an environment override for an existing secret ID |

A writer without read access needs the entry ID from the owner. Its view contains no entries. Each proposal encrypts an ID and a new value directly to the owner. The owner vault checks the signed permission, entry kind, environment binding and revision before producing a revision. The server cannot validate encrypted contents. Only the owner can change the base, add or delete entries, rename them or choose inheritance. Secret values are masked in CLI output until explicitly revealed. Masking is a display preference for an authorized reader.

The [reference profile](references-v1.md) describes how owner edits and proposal approvals update multiple encrypted heads together.

## Wire profile

Use the [wire conventions](wire.md) for compact JSON and padded standard Base64. V is `envarin.poc/config-v1`. Every packet has `context`, `envelope` and `signature`. All context elements are strings. UUIDs are lowercase canonical text, revisions are decimal starting at 1. C is the independently verified project-v1 code binding the exact project, environment, owner device, invitation, participant and recipient device. Both clients recheck the project verification, approval and provisioning signatures.

| Purpose | Ordered context |
|---|---|
| `revision` | Project ID, set ID, revision, owner device fingerprint, previous packet digest or `initial`, source proposal UUID, `edit` or `resolve`, optionally suffixed with `:cc1` |
| `view` | Project ID, set ID, revision, invitation ID, C, sorted distinct comma-separated rights, fresh grant UUID |
| `proposal` | All seven view fields followed by entry kind and fresh proposal UUID |

Each packet uses fresh X-Wing HPKE with HKDF-SHA256, AES-256-GCM by default and associated data `[V,purpose,context]`. The serialized plaintext limit is 48 KiB per packet. The sender signs `[V,purpose,context,encapsulation,ciphertext]` with both Ed25519 and ML-DSA-65. The owner signs revisions and views. The approved recipient signs proposals. Both signatures must verify. The revision digest is Base64 SHA-256 of compact JSON `[context,encapsulation,ciphertext]`.

## Consistency and limits

- The server locks the set and checks the next revision and parent digest before appending. Applying a proposal and advancing the head are one transaction. Historical packets are available only to the holder.
- Every edit makes **all** existing views of this set stale. Publish fresh views explicitly. A replacement grant has a new ID even if the rights are unchanged. Replacing or revoking a grant invalidates its outstanding proposals.
- The server sees routing IDs, grant rights, proposal kind, revision metadata, timing and sizes. It enforces membership, activation, expiry and revocation. Signatures protect packet contents. There is no independent history checkpoint to detect a server replaying an older valid history.
- This experiment uses one owner device and manual grant refresh. The separate recovery demonstration does not recover these sets. Deleting an entry preserves older revisions. Revocation cannot recall earlier copies. Terminal output and process memory can contain plaintext. Use a private test machine and synthetic inputs only.

## Re-encrypt a configuration revision

Run `rekey SET REV` as the owner for a new signed revision of the same document. Use `rekey SET REV chacha20` to migrate the owner envelope to ChaCha20-Poly1305. The initial switch requires an owner edit with all-environment scope. Standard change controls, parent checks and publication validation apply. Refresh any revision-specific grants.

The signed source suffix `:cc1` selects ChaCha20-Poly1305 for revision packets alone. Edits, reference updates and rollbacks keep the current head's suite. Historical revisions use their original envelopes. Upgrade all readers before migration. Proposals, grants, views and Agent packets retain the existing suite.

Rekeying refreshes the HPKE session with the same enrolled owner public key. It neither replaces that device nor changes a credential stored inside the document. For exposed application credentials, rotate them with their issuing services and publish replacement values.
