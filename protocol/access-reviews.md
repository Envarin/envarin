# Recertify environment access

Use the [connected Flutter workspace](../apps/flutter/README.md#recertify-environment-access) or CLI with the selected owner relationship and the device that owns the environment. Access reviews require schema V12 or later. Use matching server, native device, witness and client builds. Use synthetic data.

## Set three independent schedules

Replace ENV with the environment UUID and REASON with a UUID pointing to a private decision record. The example uses 90 days for people, 30 days for suppliers and 14 days for machines. Both duration fields are in seconds. These examples apply only while the underlying grants are still valid. Use shorter intervals for the disposable lab.

```text
access-reviews ENV
review-schedule ENV user advisory 7776000 0 REASON
review-schedule ENV organization enforced 2592000 604800 REASON
review-schedule ENV service mandatory 1209600 86400 REASON
```

| Mode | At the deadline | After grace |
| --- | --- | --- |
| advisory | Reminder in the owner's review queue and history | Stays due |
| mandatory | Due for an explicit decision | Escalated, access continues |
| enforced | Due for an explicit decision | Access denied, grants retired by the worker |

An interval is 1–315360000 seconds. Grace can also be zero. Schedules are opt-in. The first interval starts at the later of first observation and first enablement. Confirmation or reinstatement starts another interval. Changing the schedule recalculates the deadline from the same starting point. Shortening it can put subjects immediately past their deadlines. Renewing a CI authorization does not reset a service's clock. An enforced deadline applies even while the worker is down.

A user target groups the same issuer, subject and organizational relationship across invitations and devices. An organization target is the external organization's UUID. Both reviews must allow access. A direct relationship remains separate. Service targets group a Keycloak issuer, subject and client across releases, CI authorizations and Agent jobs. An Agent with CI refresh authority depends on both identities.

## Inspect and decide

```text
access-reviews ENV
recertify ENV user TARGET confirm STAMP REASON
recertify ENV organization TARGET suspend STAMP REASON
review-history ENV
review-history ENV AFTER_ORDINAL
```

Copy TARGET and STAMP from the relevant row after inspecting its bindings. The policy rows have target `-`. Check the device or client, invitation, rights, set, revision, expiry and envelope commitments. One supplier decision can affect many people. Suspending an Agent also retires its dependent CI authorizations. Readiness can stay blocked until the owner removes or replaces the Agent in a governed revision.

A changed snapshot, stale signature or replay returns HTTP 409. Fetch the queue and review it again. The owner can run `review-sweep ENV` to process due work immediately. It cannot force an early automatic suspension. History returns up to 50 events after the supplied project ordinal. Reminders and escalations are recorded in Envarin. External delivery is outside this version.

```text
access-reviews ENV
recertify ENV organization TARGET reinstate STAMP REASON
```

Reinstatement only permits fresh enrollment. Invite, verify, approve, provision and share again. Issue fresh signed packets for workloads and CI. Replace a retired Agent binding with a new ID. A separate suspension on a member or organization still applies. Confirmation cannot extend a grant's expiry, increase rights or undo revocation.

## Evidence and limits

Flutter checks the scope and SHA-256 digest of each snapshot, rejects duplicate targets and checks that every target has the corresponding category policy. The portable device and Unix vault use the [same Rust signer](../crypto/core/src/scenario/access_review.rs). Labels and time-dependent status come from the service. The dashboard signs the stamp displayed during review and never silently replaces it with a newer one. The compact history includes grant and distinct envelope counts from the inventory at decision time. Use the full CLI history for the original signed records.

The CLI verifies SHA-256 over the UTF-8 bytes of the exact PostgreSQL JSONB snapshot string and checks its scope before displaying it. The Rust owner device signs a JSON array of strings with both existing signing keys. The fields in order are `envarin.poc/access-review-v1`, environment, category, target, action, snapshot digest, mode, period, grace, reason UUID, request UUID and Unix seconds. Decisions use `-` for all three schedule arguments. The server verifies both signatures, a five-minute time window and the current snapshot before saving the decision. Automatic actions are database events linked to the signed policy. They carry no owner signature of their own.

The project [witness](audit-v1.md) sees an access-review commitment. It checks stream continuity. It does not independently reconstruct permissions or evaluate the scheduler. Retain the detailed records and independent receipts for audit. The records contain identifiers and timing. Keep them private and keep the reason text outside Envarin.

Retirement clears the invitation's wrapped seed, disables the affected encrypted grants and rejects reuse of their envelope fingerprints in the same environment. Historical signed packets used for evidence remain in storage. Envarin cannot recall downloaded ciphertext, credentials or plaintext. Rotate a potentially disclosed credential at its source, update the encrypted configuration and redeploy. Use `rekey SET REV` for a fresh encrypted revision. Rekeying alone does not change a password.
