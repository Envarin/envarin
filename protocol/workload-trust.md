# Attested workload releases

Envarin can require a fresh TPM 2.0 quote before a deployment retrieves a release, obtains a reporting challenge or submits a report. A deployment target is the UUID used in `publish`. Attestation supplements the existing service account grant, signed release, receipt and recipient encryption. It applies to the deployment API. CI, administrative and Agent job APIs retain their existing checks.

## Decide what to trust

The project owner must independently establish the device public fingerprint, TPM attestation key (AK), service identity and expected boot measurements. Verify AK provenance and its restricted signing attributes using a trusted provisioning process. Use a known-good reference image. Never automatically enroll the first key or measurement reported by the deployment host.

This proof of concept pins an RSA AK and the composite measurement of selected SHA-256 PCRs. It checks a [TPM quote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_quote.1/) and an independent Envarin device proof. The checks establish that both keys participated in the same challenge. A forwarded challenge can reach another host. This version does not validate manufacturer certificates, replay a measured boot event log, prove physical co-location or identify the running application. A malicious API can withhold or ignore decisions. Remote attestation cannot recall previously delivered ciphertext or plaintext. Treat the runtime, operator provisioning and coordinator enforcement as trust boundaries.

## Enroll a deployment

Use the matching server at migration V14. Start with a new test environment. Follow [protected device provisioning](../integrations/protection/README.md) to create the device. Retain the directory and independently verify the public fingerprint. A local unlock provider such as Azure Key Vault can be used alongside an independent TPM AK.

**The first successful enrollment enables the allowlist across the environment immediately.** Existing deployments without a matching target, service identity and device pin lose access. Plan the rollout before enabling this in a shared environment. There is no password or policy bypass. Environments without any trust records continue to use existing release authorization.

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
trust-device SET ENV TARGET initial FILE
trust-list SET ENV
publish SET REV ENV TARGET CLIENT SUBJECT PIN PUBLIC_FILE
```

Record the enrollment ID and release receipt independently. The owner device signs the project, environment, target, new ID, predecessor, service identity, pin, AK, selection, digest and lifetime using the existing dual-signature scheme. Each environment requires a unique device pin and AK per enrollment.

## Run and renew

Install the [quote helper](../integrations/protection/quote.py) as a trusted executable on the Linux deployment host. It requires Python 3, tpm2-tools in `/usr/bin`, access to `/dev/tpmrm0` and an already provisioned persistent AK usable without a password. Restrict access to that TPM. These settings are local operator choices.

```sh
export ENVARIN_QUOTE_HELPER=/opt/envarin/quote.py
export ENVARIN_AK=0x81000011
export ENVARIN_PCRS=0,7
```

Use the ordinary [workload commands](workload-identity.md). The helper quotes only the locally selected PCRs. The API issues a 32-byte unpredictable nonce bound to the policy, release, access token and operation. The Rust device signs the nonce, release receipt and quote digest. The server verifies both signatures, exact nonce, safe clock flag, TPM structure, bank, selection and digest. A successful response yields a one-use ticket valid only for the same token, policy, release and operation. Its expiry is measured from challenge issuance. Avoid logging request bodies or the `X-Envarin-Ticket` header.

## Suspension and secure replacement

A valid proof of changed measurements automatically suspends the target. An incorrect AK, malformed proof, expired challenge, replay or missing evidence denies the operation without authorizing a suspension. Detection occurs when the workload presents evidence. A host that goes silent or cannot open its locally sealed key can be denied without sending a drift event. Plain `run` checks at release and reporting boundaries. The [leased supervisor](workload-identity.md) also obtains fresh evidence on authorization refresh and stops the direct child if renewal fails.

1. Inspect `trust-list SET ENV` for current status and ID. Contain the incident at the host and provider. Withdraw affected releases and revoke any exposed credentials. A suspended device cannot restore itself by rebooting.
2. Provision a separate directory and a new Envarin device, with a new restricted AK. Verify both keys and approve the new measurement independently. Retain the same target UUID. Do not copy the old device vault.
3. Run `trust-device SET ENV TARGET PREVIOUS_ID NEW_FILE`. Use the latest state ID, including any suspension. The server rejects stale predecessors and reuse of either historical key in the environment. The previous enrollment and its tickets immediately cease to authorize access.
4. Publish fresh encrypted releases for the new device on each affected set. Confirm successful verification and encrypted reports before retiring the old infrastructure. An additional target with its own keys can be staged before a planned cutover.

Enrollment, suspension evidence and replacement records remain in witnessed history. A matching V14 backup includes these permanent decisions and excludes pending challenges and tickets. See the server checkout's `federation/README.md` for deployment permissions and the isolated integration lab.
