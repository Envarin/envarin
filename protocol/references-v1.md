# Shared sets and entry references

The native CLI and connected Flutter apps resolve [configuration sets](configuration-v1.md) on the project owner's device. The owner chooses which inputs an application may receive. Only the resulting encrypted consumer snapshot goes through the existing sharing or [deployment](deployment-v1.md) workflow. Use matching server and client checkouts and synthetic data.

## Resolution rules

1. A reference is specific to one environment UUID, project and owner device. Each link has a random opaque identifier. A whole-set link includes all effective ordinary values and only the explicitly selected secret IDs. An entry link selects one stable ID with its expected kind. A prefix applies to a whole set and an alias applies to one entry. Imported IDs derive from the reference ID and upstream ID, preserving identity across renames.
2. Every hop requires explicit secret selection. An unset secret, an excluded entry or an ID with the wrong kind cannot satisfy a required selection. A local configuration value can shadow an imported configuration value. Secret and configuration names cannot collide across kinds. Conflicting imports, cycles (including frozen edges), invalid names and missing required sources abort the save.
3. Resolve each environment independently in dependency order. A value supplied locally, including an empty string, wins over an imported value. An exclusion removes the input. Resuming inheritance follows the link again. The owner sees the reference, source ID and source revision in the effective view. Recipient projections omit this provenance.
4. The environment default starts **pinned**. An inherited link follows the owner's configured default. A live link updates when its selection changes. A pinned link retains the materialized selection even after the source changes. The owner can repin to the current or a specific historical source revision. A historical pin uses the material stored at that revision, including its transitive inputs.
5. The owner client refreshes affected sets during edits and approved proposal applications. Unchanged selections retain their last materialized revision. For example, adding an unselected secret leaves consumers unchanged. Explicit overrides can also mask changes. Updated clients also process managed distribution for changed consumer revisions. Refresh legacy grants and deployment releases explicitly. Pinned recipient snapshots remain read only.

The owner may set the default through any set in the project on that device. The encrypted declaration lives on the set used for the last default change. Moving it can create a revision on the previous set as well. Preview a policy change before applying it.

## Permissions

- Only the active holder of both sets can authorize a reference. A consumer grant does not grant access to the source, its history, sibling entries or the graph. The owner explicitly authorizes redistribution of the selected inputs by linking them and granting the consumer. Source and consumer grants are independent. If a recipient has both, revoking one does not cancel the other.
- Each materialized consumer applies its own environment grant. A configuration-only reader cannot see imported secret names or values. Secret name visibility, reveal and complete export retain their existing separate checks. A workload receives only the explicitly published consumer snapshot.
- Only an owner can create, repin, override or remove links. A recipient can propose changes only to local entries in its granted set. An imported ID is rejected on owner review. A supplier proposal on the original source goes through owner approval before any downstream update.
- Removing a link invalidates old consumer grants by advancing the consumer revision. Revocation cannot recall earlier copies. Publication can refresh eligible managed grants under current distribution policies. Legacy grants and workload releases require explicit updates.

## Connected owner workflow

The Flutter [References page](../apps/flutter/README.md#share-settings-across-services) requests encrypted project heads. The portable Rust engine opens them and returns a local graph for one environment. The graph contains titles, IDs, revisions, names, kinds, link settings and override states. Neither the graph nor the impact preview includes entry values. Only the owner workspace can inspect this graph. An ordinary consumer sees its granted projection.

A new explicit pin can carry a historical source packet in the local link operation. The client verifies the signed revision chain from the current source to the requested version and selects from that version's effective entries. The resolver checks the project, set, signature and revision bounds. Switching source or revision in the import dialog clears prior secret choices. Historical packet selection does not roll back the source or alter other consumers.

A live path in the graph shows possible propagation. To preview a change, the engine resolves and signs a candidate batch locally, then compares each changed packet with its parent. The owner submits the same batch after confirmation. A change to any head invalidates the preview. Approval rules still apply, and a pending change leaves active sets untouched.

## Signed saves and consistency

The [resolver](../crypto/core/src/scenario/project/configuration/references.rs) authenticates every owner revision and checks its project, set, version and device pin. Names, links, selections, defaults, source revisions, overrides and resolved values stay inside encrypted documents. Previous documents with an `entries` field remain readable. New documents use `local` for direct entries so an older reader cannot silently drop imported values.

For edits the client retrieves encrypted sibling heads using `GET /v1/sets/{set}/peers`. Both an edit and a proposal application send a batch to their existing PUT routes. The batch contains `previous` (all head digests by set UUID), `updates` (changed packets by set UUID), `scope`, `digest` and `signature`. A governed submission also has a [change control](change-control.md) envelope. Each revision retains its own config-v1 signatures and parent digest. The edited set uses source `edit` or the proposal UUID. Dependent revisions use `resolve`.

Both Ed25519 and ML-DSA-65 sign compact JSON `["envarin.poc/config-v1","batch-v2",project,target,source,scope,previous,digests]`. The final object maps each updated set UUID to its config-v1 packet digest. Both maps use lexicographic UUID order. A database transaction locks the project and holder's write scope and all its existing heads, checks every expected digest, validates the signatures and appends all changed revisions together. A lost race requires a fresh resolution. The server sees correlated IDs and revision timing, which can suggest relationships. It cannot inspect the rules or validate the semantic choices made by a compromised owner client.

## Lab boundaries

This proof of concept works within one owner device and project. The holder loads the whole project graph on each save. The lab bounds each holder's project at 64 sets and 320 KiB of stored head packets combined, with 64 links per set, a 256-entry environment limit and the existing 48 KiB plaintext packet limit. Live dependency resolution runs during a client save. Deployment publication remains explicit. The server walkthrough is in `examples/lab/references.md`.
