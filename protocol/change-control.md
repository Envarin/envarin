# Configuration change control

The [connected Flutter workspace](../apps/flutter/README.md#review-and-publish-governed-changes), native CLI and matching Community server exercise publication controls with synthetic data. See the server checkout's `examples/lab/changes.md` for the walkthrough. This experiment extends the [atomic reference resolver](references-v1.md) and [project provisioning](project-v1.md).

## Policy evaluation

The owner chooses an environment baseline and optional stricter rules on individual sets. No policy means immediate publication. A per-set rule never relaxes the environment baseline. An immediate per-set rule removes that set's additional requirements.

| Mode | Publication condition |
|---|---|
| `immediate` | Owner submits a valid signed update and all applicable checks succeed |
| `commit` | Also requires a nonblank encrypted message of at most 1,024 UTF-8 bytes |
| `approval` | Also requires independent signed approvals and an explicit publication by the original owner device |

The vault signs one environment ID for a local override, link change, environment default or approved proposal. Base edits, global renames, deletions and rollback use `all`. These conservatively evaluate every project environment. Initial creation of an empty set is administrative. Its first entry follows the normal change policy.

Resolve live dependencies before evaluation. For each applicable environment, take the strongest mode, highest required count and highest owner-organization minimum across the baseline and all changed sets. Each environment must satisfy its own requirements. The whole batch waits if any affected consumer needs review. Pinned consumers that did not change impose no additional requirements. A pending change has no effect on active heads, shares or deployment releases.

## Evidence

The [native vault](../crypto/core/src/scenario/project/configuration/governance.rs) and Quarkus server use the existing config-v1 packet and wire conventions. Let V be `envarin.poc/config-v1` and H the existing typed JSON fingerprint. Both signatures are required throughout.

1. The owner nominates an active, independently verified invitation using a signature on `[V,"change-reviewer",code]`. The invitation code binds the project, environment, person, organization relationship and device. An invitation alone confers no review role. The role itself grants no read, export or write access.
2. The signed batch manifest and digest bind the target, scope, source operation, entire parent graph and every changed encrypted packet. The server verifies this manifest before evaluating policy. If a message is needed, HTTP 428 returns the requirements, eligible reviewer mandates and a stamp over ordered policy versions and reviewer registration IDs. The client must resubmit the same signed batch with encrypted notes.
3. The owner vault checks each active invitation proof and nomination. A note contains a fresh random salt, commit message, resulting revision numbers and requirements. The same note is encrypted separately for the owner and each designated eligible reviewer. The `change-note` context is the change UUID, project, target set, scope, batch digest, policy stamp, H(note) and recipient invitation code or `owner`. The client checks the commitment after decryption.
4. A reviewer reads the signed summary locally, checks the expected receipt and signs `[V,"change-vote",receipt,decision]` with the selected device. The receipt is the digest of that individual encrypted note. A vote binds one recipient, decision, batch and policy. A rejection terminates the change.
5. The owner publishes the stored batch. The server checks every parent, the author, any supplier proposal and grant, policy versions, active reviewer bindings, vote signatures and quorum again under the write lock. It appends every resulting revision and records publication in one transaction. Other pending batches on the same holder graph become stale.

Reviewer identities are Keycloak issuer and subject pairs within the lab. Multiple invitations, devices or relationships for one subject contribute one vote per environment. Both the applying owner and the author of the underlying replacement proposal are excluded across relationships. The internal minimum counts only reviewers acting through the project owner's organization. Service tokens cannot vote. Different accounts belonging to one natural person are not linked by this prototype.

## Connected workspace

The owner sees governed history for any affected set. When a downstream set appears in a batch, **Changes** routes decisions to the original target after checking the signed revisions. The reviewer inbox uses the selected relationship and device to find active reviewer invitations and queries pending notes per invitation. An approval already recorded through another invitation for the same issuer, subject and environment appears as a prior vote.

The workspace opens notes locally in the same Rust engine on native and WebAssembly. It compares the signed scope, target, requirements and revisions with the selected context and server metadata. Before a decision the client reopens the note and requires the exact receipt shown at review. This includes owner publication and cancellation. The owner signs the release for Agent batches. The client never submits decrypted messages or configuration entries with a decision.

The API supplies vote totals and internal counts per environment. Those counts and display names are informational. Only the server's locked publication check determines whether a change is admissible. Reviewers receive no additional access to set titles, keys or values. After successful publication, the owner client runs the same managed share refresh as the CLI.

## Batches with enrolled Agents

The owner CLI and connected workspace also answer a policy challenge for immediate publication whenever a batch contains Agent inputs. Signing an empty policy requires no message. The server verifies the owner-certified rules and reviewer roster against its locked plan. It stores the manifest, policy, approvals and any required owner publication signature with the job. See [independent Agent verification](agent-v1.md#independent-governance-and-replay-checks) for the local quorum checks and checkpoint lifecycle.

## Connected revision comparison and rollback

The owner-only history index includes the revision digest, parent digest, source, timestamp and any matching published change. The client checks descending revision numbers, parent continuity and the initial marker. It authenticates the active packet and walks down to the requested revision using the signed packets. It retains a verification boundary for this selection. Reopened packets must still match their recorded digests. The server supplies timestamps and links to change records. Independent detection of a server presenting a complete older chain requires a separate trusted checkpoint or witness.

The portable `revision_info` and `compare` operations use the same Rust engine on both platforms. Comparison requires two owner-authenticated snapshots of the same project and set. The result includes names and change classifications without plaintext values or value fingerprints. Historical comparisons use the materialized inputs at each revision. Rollback preview runs `restore` against the current graph first, then compares each proposed packet with its current parent. It reports Base and the affected environments with explicit declarations or references in either snapshot. Environments without declarations inherit applicable Base changes.

The workspace submits the same encrypted batch that was previewed. Publication checks all parent digests under the graph lock. Rollback follows the existing all-environment edit protocol, including schema validation, review, Agent governance and post-publication grant delivery. Immediate rollbacks appear as owner edits. A governed note can identify the source revision. No historical permissions or Agent enrollments are reinstated.

## History and trust boundaries

- `changes` lists the last 100 governed submissions affecting a set. Immediate edits remain visible in revision history. Pending submissions are immutable. Cancel and submit a replacement to change the message or content. A policy or reviewer roster change invalidates pending submissions for the holder graph.
- Rollback creates a new revision from an older local document, keeps today's reference defaults and re-resolves live inputs. It uses today's approval requirements. It cannot restore revoked grants or deployments. Historical secret material may be restored in this synthetic experiment. There is no retired-credential registry yet.
- Reviewers see the owner's message and a signed summary. They cannot independently inspect an encrypted value diff through this workflow. The server sees policy metadata, identities, affected set IDs, revision numbers, decisions, lengths and timing. It relies on the trusted owner client for correct scope, complete resolution and message validation.
- Policy administration and reviewer assignments are separate owner privileges. Their changes are recorded and take effect immediately without a vote. The server and database are trusted for enforcement, identity state and history. This does not provide external tamper evidence or independent governance of policy changes.
- The lab permits approval counts from 1 to 12, subject to the 512 KiB transport limit on the combined batch and reviewer envelopes. A missing quorum or oversized request blocks publication. Use only synthetic messages and data.
