# Attestation and continuous trust monitoring

Envarin can require a fresh TPM 2.0 quote before a deployment retrieves a release, obtains a reporting challenge or submits a report. A deployment target is the UUID used in `publish`. Attestation supplements the existing service account grant, signed release, receipt and recipient encryption. Owners can independently enable the same challenge protocol for Agents, CI pipelines and audit witnesses. All existing access checks remain in force.

## Decide what to trust

The project owner must independently establish the device public fingerprint, TPM attestation key (AK), service identity and expected boot measurements. Verify AK provenance and its restricted signing attributes using a trusted provisioning process. Use a known-good reference image. Never automatically enroll the first key or measurement reported by the deployment host.

This proof of concept pins an RSA AK and the composite measurement of selected SHA-256 PCRs. It checks a [TPM quote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_quote.1/) and an independent Envarin device proof. The checks establish that both keys participated in the same challenge. A forwarded challenge can reach another host. An optional [customer verifier](../integrations/protection/VERIFICATION.md) validates an EK certificate chain, binds the AK by credential activation and checks a measured boot log against a signed quote. Neither path proves physical co-location or identifies the running application. A malicious API can withhold or ignore decisions. Remote attestation cannot recall previously delivered ciphertext or plaintext. Treat the runtime, operator provisioning and coordinator enforcement as trust boundaries.

## Flutter owner workflow

Use [the connected workspace](../apps/flutter/README.md#require-remote-attestation) with a matching Rust bridge and Quarkus server. The portable client signs a 15-field enrollment against the owner's verified revision and selected environment. The portable signing path excludes workload quotes and fleet staging. The owner inventory endpoint returns the latest owner authorization for the current keys separately from the service's reported state ID, effective digest, last proof and deadline. The client verifies Ed25519 and ML-DSA-65 locally before displaying a policy or allowing replacement. The inventory is a point-in-time report. A signature on the baseline does not establish freshness or completeness of the server response.

Suspension creates a new state ID. Supply this current ID as the predecessor for a replacement. An enrollment signed for an earlier ID is stale. Flutter checks the latest snapshot before signing, and the database checks the predecessor and rejects reuse of historical keys when appending the decision. Verify the resulting baseline and reissue access before expecting a new proof.

## Independent verifier monitoring

The owner inventory includes recent server events and the latest signed certificate snapshot for the current proof policy. See [Trust monitor](../apps/flutter/README.md#manage-customer-verifiers-and-monitor-trust). An authenticated drift or deadline suspension retains the predecessor's last snapshot. Replacements start with no health evidence.

With monitored mTLS, the verifier signs the compact JSON array below with its pinned Ed25519 verdict key. Each field is a string. Hashes are lowercase hex SHA-256, certificate fingerprints cover DER leaves, and times are decimal Unix seconds.

```text
["envarin.poc/verifier-health-v1", signed_baseline_id, hash_of_raw_verdict_signature,
 observed, measured_digest, verifier_tls_hash, verifier_tls_expiry, relay_tls_hash,
 relay_tls_expiry, endorsement_hash, endorsement_expiry, earliest_crl_next_update]
```

The CLI forwards the report only when the coordinator advertises support. The coordinator validates the original nonce-bound verdict, report signature, verdict hash, baseline and measurement. Report timestamps may be up to 60 seconds ahead or 180 seconds behind. A promoted policy references its original signed stage ID. Invalid reports deny access. Legacy verdicts remain supported without a report. A report alone never grants access or extends the proof deadline.

Flutter checks the owner signatures, the pinned report signature, baseline and effective measurement locally. The server reports ordering, activity and observation times. It could omit evidence or replay a previously valid snapshot. A report describes one successful verification and cannot establish current connectivity. The bounded operational history is excluded from recovery archives. The durable policy audit stream remains independent.

## Enroll a deployment

Use the matching server at migration V22. Start with a new test environment. Follow [protected device provisioning](../integrations/protection/README.md) to create the device. Retain the directory and independently verify the public fingerprint. A local unlock provider such as Azure Key Vault can be used alongside an independent TPM AK.

**The first deployment enrollment enables the workload allowlist across the environment immediately.** Existing deployments without a matching target, service identity and device pin lose access. Plan the rollout before enabling this in a shared environment. There is no password or policy bypass. Environments without any trust records continue to use existing release authorization.

Prepare a trusted JSON file on the owner device. Use only synthetic data. Replace the placeholder values.

```json
{
  "client": "worker",
  "subject": "11111111-2222-4333-8444-555555555555",
  "pin": "BASE64_ENVARIN_DEVICE_PIN",
  "ak": "BASE64_DER_SUBJECT_PUBLIC_KEY_INFO",
  "pcrs": "0,7",
  "digest": "LOWERCASE_SHA256_HEX_OF_CONCATENATED_RAW_PCR_VALUES",
  "seconds": 45
}
```

- The subject is the Keycloak service account UUID. Use the same values for publication.
- Supply a restricted RSASSA/SHA-256 AK with a 2048–4096 bit RSA public key. Encode its DER SubjectPublicKeyInfo as standard base64 with padding. Compare it with the independently approved inventory record.
- List unique, ascending decimal PCR indices from 0 to 23, without spaces. The expected digest is SHA-256 over their concatenated 32-byte values in that order. A PCR value by itself is insufficient even for a single index.
- Choose 15–120 seconds for the entire challenge and ticket lifetime. Shorter windows give slower TPMs less time to respond.

From the owner's selected membership, use the existing configuration set as evidence of ownership. The policy covers the same target across all sets in that environment.

```text
trust-device SET ENV TARGET initial FILE [SIGNED_FILE]
trust-list SET ENV
publish SET REV ENV TARGET CLIENT SUBJECT PIN PUBLIC_FILE
```

Record the enrollment ID and release receipt independently. The owner device signs the project, environment, target, new ID, predecessor, service identity, pin, AK, selection, digest and lifetime using the existing dual-signature scheme. Each environment requires a unique device pin and AK per enrollment.

## Monitor other services

Add `purpose` and `silence` together to the policy file. To require a separate verifier, also include `verifier` with its base64 DER Ed25519 SubjectPublicKeyInfo. For example, an Agent can add these three fields to the seven above.

```json
{
  "purpose": "agent",
  "silence": 300,
  "verifier": "BASE64_DER_ED25519_VERIFIER_PUBLIC_KEY"
}
```

| Purpose | Allowlist scope | Protected operations |
| --- | --- | --- |
| `workload` | Environment and deployment target | Fetch, challenge, report |
| `agent` | Environment | Job read, history, validation, delegated refresh, rotation and previews |
| `ci` | Environment | Grant retrieval and schema submission |
| `witness` | Whole project | Audit pulse and each event page |

Use the same `trust-device` and `trust-list` commands. Assign a stable random target UUID per service. Use the actual Keycloak client and service subject and the Envarin device fingerprint, including for a witness. Obtain that fingerprint with `workload key DIR LABEL PUBLIC_FILE` on the witness device. The audit checkpoint pin has a different purpose. A witness policy is administered from one environment and applies to all project readers because the feed spans environments.

The first enrollment for each purpose restricts that whole scope immediately. Enroll each service identity separately. Within one scope and purpose, a given client and subject use one device across jobs. A suspended policy keeps the allowlist enabled. Existing seven-field deployment policies keep their original behavior. The owner signs the new fields including the verifier pin or the internal absent marker `-`. Phase the rollout to avoid interrupting existing services.

Choose `silence` in seconds from 30 through 604800, allowing for polling, slow hardware, retries and downtime. Zero disables silence suspension and still requires fresh evidence at every protected request. Use zero for sporadic CI or one-shot deployments unless missed runs should trigger replacement. A nonzero deadline starts at enrollment and advances only after successful verification. There is no separate heartbeat credential.

## Signed baselines and OS changes

Use [fleet management](fleet.md) to coordinate the transition across multiple devices.

With a pinned independent verifier, export the owner-signed baseline to a new file using the optional last argument of `trust-device`. Install it on the [customer mTLS service](../integrations/protection/ROLLOUT.md) after confirming the ID. Both Ed25519 and ML-DSA-65 signatures must verify. Baselines cover project, environment, target, ID, predecessor, service identity, device, AK, ordered selection, digest, lifetimes, purpose and verifier. A transition appends the candidate digest, start and retirement timestamps to that same signed array.

Use the [controlled update procedure](../integrations/protection/ROLLOUT.md#controlled-os-update) to move a device to a new OS measurement without rotating its keys. The first valid proof of the approved successor commits the change. Earlier measurements and old tickets stop working. The allowlist and normal silence checks stay in effect. An expired stage without promotion is a suspension.

## Run and renew

Install the [quote helper](../integrations/protection/quote.py) as a trusted executable on the Linux deployment host. It requires Python 3, tpm2-tools in `/usr/bin`, access to `/dev/tpmrm0` and an already provisioned persistent AK usable without a password. Restrict access to that TPM. These settings are local operator choices.

```sh
export ENVARIN_QUOTE_HELPER=/opt/envarin/quote.py
export ENVARIN_AK=0x81000011
export ENVARIN_PCRS=0,7
```

Use the ordinary [workload commands](workload-identity.md). The helper quotes only the locally selected PCRs. The API issues a 32-byte unpredictable nonce bound to the policy, release, access token and operation. The Rust device signs the nonce, release receipt and quote digest. The server verifies both signatures, exact nonce, safe clock flag, TPM structure, bank, selection and digest. A successful response yields a one-use ticket valid only for the same token, policy, release and operation. Its expiry is measured from challenge issuance. Avoid logging request bodies or the `X-Envarin-Ticket` header.

Use the same settings for the Agent, witness or CLI pipeline. For a pinned verifier also set `ENVARIN_VERIFIER_HELPER` to an absolute [relay executable](../integrations/protection/VERIFICATION.md). Local and remote expectations must agree. See the [GitHub Actions profile](../integrations/github-actions/README.md#attested-ci-submissions). Each service ticket binds the access token, policy, live grant, request method and path. Attested Agent and witness watches wait at most 15 seconds after successful polls. An attested workload running a direct child checks again after 15 seconds, sooner when lease renewal requires it. Failed reauthorization stops the direct child. Allow for operation duration, network latency and error backoff when setting deadlines.

## Suspension and secure replacement

Authenticated measurement drift suspends the target immediately. Malformed or replayed proofs and unavailable verifiers cannot renew trust. The API denies overdue access even if the five-second background sweep is delayed. The sweep records a durable suspension with reason `silence`. Missing or expired Agent trust also blocks use of cached validations and delegated CI grants. This control governs future API access. Isolate the host and revoke already delivered credentials separately.

1. Inspect `trust-list SET ENV` for current status and ID. Contain the incident at the host and provider. Withdraw affected releases and revoke any exposed credentials. A suspended device cannot restore itself by rebooting.
2. Provision a separate directory and a new Envarin device, with a new restricted AK. Verify both keys and approve the new measurement independently. Retain the same target UUID. Do not copy the old device vault.
3. Run `trust-device SET ENV TARGET PREVIOUS_ID NEW_FILE`. Use the latest state ID, including any suspension. The server rejects stale predecessors and reuse of either historical key in the environment. The previous enrollment and its tickets immediately cease to authorize access.
4. Reissue affected Agent jobs or CI grants for the new device. Re-establish witness checkpoints from independently trusted history. For deployments, publish fresh encrypted releases for the new device on each affected set. Confirm successful verification and encrypted reports before retiring the old infrastructure. An additional target with its own keys can be staged before a planned cutover.

Enrollment, suspension evidence and replacement records remain in witnessed history. A matching V18 backup includes these permanent decisions and excludes pending challenges, tickets and last-seen timestamps. After recovery the deadline falls back to original enrollment time. An overdue device needs replacement even if it recently checked in before backup. See the server checkout's `federation/README.md` for deployment permissions and the isolated integration lab.
