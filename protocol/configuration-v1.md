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

Inheritance follows subsequent base changes. The owner sees unset and excluded entries to manage them. A recipient gets a separately sealed view with only the effective entries allowed by the grant. It omits all other environments and the base document. Managed readable views include the encrypted title. Write-only and legacy views omit it. Disclosing a name or value always requires explicit access. The recipient can retain whatever its device can open.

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
- Older unpinned views cannot be used after publication. The owner client automatically replaces eligible managed views. Legacy views require an explicit share. A replacement grant has a new ID even if the rights are unchanged. Replacing or revoking a grant invalidates its outstanding proposals.
- The server sees routing IDs, grant rights, proposal kind, revision metadata, timing and sizes. It enforces membership, activation, expiry and revocation. Signatures protect packet contents. There is no independent history checkpoint to detect a server replaying an older valid history.
- This experiment uses one owner device. Automatic delivery runs on that device. The separate recovery demonstration does not recover these sets. Deleting an entry preserves older revisions. Revocation cannot recall earlier copies. Terminal output and process memory can contain plaintext. Use a private test machine and synthetic inputs only.

## Re-encrypt a configuration revision

Run `rekey SET REV` as the owner for a new signed revision of the same document. Use `rekey SET REV chacha20` to migrate the owner envelope to ChaCha20-Poly1305. The initial switch requires an owner edit with all-environment scope. Standard change controls, parent checks and publication validation apply. Inspect distribution results and refresh legacy shares.

The signed source suffix `:cc1` selects ChaCha20-Poly1305 for revision packets alone. Edits, reference updates and rollbacks keep the current head's suite. Historical revisions use their original envelopes. Upgrade all readers before migration. Proposals, grants, views and Agent packets retain the existing suite.

Rekeying refreshes the HPKE session with the same enrolled owner public key. It neither replaces that device nor changes a credential stored inside the document. For exposed application credentials, rotate them with their issuing services and publish replacement values.

## Managed distribution

Updated CLI and Flutter clients issue managed grants. The existing view context is unchanged. The owner signs and encrypts two additional kinds of packet with the same packet primitives, separate purposes and the owner device as recipient.

| Purpose | Ordered context |
| --- | --- |
| `distribution` | Project ID, environment ID, owner device fingerprint, increasing policy version starting at 1 |
| `continuation` | The seven view fields, view digest, source revision digest, policy digest, predecessor grant ID or `manual`, `follow` or `pinned`, `clear` or `review` |

The encrypted policy holds independently inheritable flags for variable updates, variable additions, secret updates and secret additions. The first three allow automatic delivery by default. Override order is entry within set, invitation within set, set, environment, built-in defaults. True allows delivery within existing rights. False withholds changes for explicit review. Pinning is a separate choice for each share.

An owner receipt contains the policy version, sealed comparison material for released entries, and any withheld IDs and names. The Rust engine compares **effective recipient projections** including references and applicable defaults. It never uses an entry visible only in another environment as evidence that the recipient already received it. A newly visible secret is withheld by default, including its name. A names-only view does not change just because its hidden value rotated. Renames, reclassification and previously withheld entries require manual review. Removed entries disappear. A fresh explicit share releases the entire current projection within the selected rights. A partial projection cannot be exported.

After a successful publication the owner client checks every updated set, including downstream sets. For each eligible grant, Rust authenticates its previous receipt, the environment policy, the new revision and the provisioned recipient. It uses the original code and rights from the owner-signed receipt and checks the immediate predecessor digest. The server verifies both signatures, current policy and head digests, exact live predecessor and invitation under lock before replacing one grant. Expiry, suspension, revocation and device checks still apply. Pinned older revisions allow reads only. An explicit `share SET REV INVITE CODE RIGHTS [pinned]` replaces any existing grant.

Publication and per-recipient delivery are separate transactions. A pending change has no delivery. An interrupted or unsupported publisher leaves older unpinned views unreadable. Retry a one-revision gap or use explicit sharing. Neither the server nor the CI refresh Agent has general owner signing authority. Distribution events are permanent witness records. Operators see routing, versions, delivery mode and whether review is needed. Clients still depend on server freshness between independent witness checks. This proof of concept does not provide an offline rollback checkpoint for every owner session.

## Delegated delivery

The owner enrolls a dedicated `redistribute` assignment in the signed configuration graph. Every published revision carries the resolved environment view, title, readiness and defaults encrypted to that Agent in a governed `agent-input`. No interactive owner login is required at delivery time. Pinned, manual, ordinary follow grants and other Agent modes are excluded.

The first view and continuation are signed by the owner. Its `redistribution` mandate encrypts the recipient public keys, initial snapshot and scoped policy to the Agent. Its signed context contains the seven initial view fields, environment, assignment ID, Agent pin, expiry, policy digest and owner pin. The policy digest must match the current environment version. A policy edit requires reauthorization, including when a different override changed.

The Agent verifies the anchored revision chain, approval evidence, assignment, expiry and optional witness before opening a delivery. It compares the latest published projection with the last delivered snapshot. Offline edits need no intermediate deliveries. Withheld entries stay withheld, including their names. The signed local checkpoint records the last observed parent revision and digest per invitation, rejecting older or conflicting parents. It supports up to 2,048 distinct invitations per assignment. Keep the checkpoint with the device.

| Packet | Context and destination |
| --- | --- |
| `view` | Seven view fields plus mandate digest, sealed to the authorized recipient |
| `redistribution-progress` | Thirteen continuation fields plus mandate digest, sealed to the Agent for the next comparison |
| `continuation` | Progress context plus progress digest, sealed to the owner for review |

The recipient checks the owner signature, Agent pin, matching scope, rights and mandate digest, then the Agent signature. The owner checks the same chain for review. The API locks the current set, job, invitation and policy before accepting a signed replacement of the exact prior grant. Only one racing response can succeed. If the reply is lost, the next poll skips an already delivered grant. A retry of an uncommitted delivery may generate fresh ciphertext. The witnessed distribution event retains the mandate and sealed progress alongside the receipt.

The customer trusts the Agent to handle the effective configuration and enforce the projection policy. Current membership, revocation and policy freshness at delivery depend on the live service. The optional revision witness does not independently prove current grant eligibility. Use matching clients for delegated shares.
