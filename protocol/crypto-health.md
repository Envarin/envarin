# Cryptographic inventory and health

Use the native CLI with a matching Community server. Sign in, select an owner relationship and unlock the device that owns the configuration sets. In the interactive console run one of these commands with a project UUID.

```text
crypto-health PROJECT
crypto-health PROJECT LOCAL_POLICY_FILE
```

The report covers the selected owner device. Run it separately for each owner device if `other_sets` or `other_environments` is nonzero. The report never merges identities. The endpoint requires an active relationship, organization ownership and a live project. Inventory requests do not create revisions, rotate keys or change access.

## Local policy

The optional file uses JSON or YAML. This example schedules a review after 180 days of enrollment, with 14 days of notice. One environment uses a 90-day limit and identifies the original recipient suite for migration. Substitute a real environment UUID.

```json
{
  "rotation_seconds": 15552000,
  "warning_seconds": 1209600,
  "deprecated_suites": [],
  "compromised_pins": [],
  "environments": {
    "33333333-3333-4333-8333-333333333333": {
      "rotation_seconds": 7776000,
      "deprecated_suites": ["aes256"]
    }
  }
}
```

Add independently reported device fingerprints to `compromised_pins` as canonical Base64 strings. The CLI keeps this comparison local. A match flags a device for incident response. It does not revoke access. A missing match cannot establish that a device is safe. The owner and each environment use the union of applicable reported pins and deprecations. Environment rotation limits can only be tighter than or equal to a project limit. Unknown environments and unsupported suite IDs fail the report. The default warning window is seven days. No rotation interval or deprecated suite is assumed.

## Reading the result

- **Current owner revisions.** Rust verifies both signatures, project, device and revision context and opens each head locally. The CLI compares its digest and revision with the returned metadata. Project totals count each set once. An environment counts sets with an effective entry, a reference, a schema specific to that environment or an Agent binding. Base secrets count only where inherited or overridden. A shared revision may appear in multiple environments. Zero applicable heads gives a null percentage.
- **Migration.** `chacha20_percent` is the integer percentage of current owner revisions using the ChaCha20-Poly1305 HPKE profile. It is an inventory measure, independent of which suites the customer deprecates. `prior_chacha` counts previous revisions with the migration marker reported by the server. Historical ciphertext is not opened for this report. Use [rekey](configuration-v1.md#re-encrypt-a-configuration-revision) for owner envelope migration.
- **Environment bindings.** Outstanding recipient grants, workload releases, CI authorizations and current Agent jobs are separate from owner revisions. Their current protocol uses AES-256-GCM recipient envelopes. The report flags stale revision numbers, disabled recipients and expiring or expired authorizations. Revoked grants and superseded Agent jobs are outside the inventory. A binding does not prove that a workload is running or that a user could authenticate.
- **Dates.** Timestamps use Unix seconds. Device age and the local rotation deadline use server-reported device enrollment. A revision's age uses its creation time. For machine contacts without enrollment evidence, age remains unknown. Authorization expiry never substitutes for key age.
- **Findings.** `critical` covers reported compromises and overdue rotations. Warnings cover upcoming deadlines, binding problems and customer-deprecated suites. Missing coverage or dates appear in `unknown`. The top-level status prioritizes critical, warning, unknown and then ok. Inspect all three lists even when one has higher priority.

The report excludes configuration names and values, private keys, ciphertext and policy file contents. Protect the resulting inventory because IDs, pins, relationships and timing are sensitive. Only the returned current owner packets are authenticated locally. Server omissions, stale valid snapshots, dates and binding state require separate corroboration, including [independent audit witnessing](audit-v1.md). Backup custody and recovery evidence stay on the customer side. Run the server checkout's `recovery/managed.py health` for that deployment.

Use the [incident Agent](incidents-v1.md) to publish a scoped signed observation, apply notification thresholds, track corrective actions and verify the resulting history.
