# Configuration delivery and private evidence

The native CLI extends [configuration sets](configuration-v1.md) with local file delivery and a separate workload path. Use only synthetic inputs. See `examples/lab/deployment.md` in the matching Community server checkout for the three-account walkthrough.

## Files

The CLI asks the Rust vault for one effective environment at a specified current revision. The holder can export directly. A recipient must have `config.read,export,secret.read` in one signed view. The Rust client and server reject a partial export grant. A recipient already able to see all values could copy them outside this client. The export permission governs this workflow.

The renderer sorts names, preserves empty values, rejects NULs and completes validation before writing. The native writer creates a private temporary file, syncs its contents and publishes it with a no-replace hard link. Use a private local directory that supports hard links. Interrupted writes can leave a private temporary file. The result is **plaintext**. The client reports successful creation separately from read access. The server records IDs, revision, format, device and time. File paths and contents stay local. The owner can inspect the last 100 export claims. These claims cannot prove how the file was used.

| Format | Target and constraints |
|---|---|
| `shell` | POSIX export statements with literal single-quote escaping. Source only trusted configurations in a clean shell. Shell-managed names can have special behavior. |
| `dotenv` | python-dotenv single-quoted strings. Rejects CR and interpolation openers. Other dotenv implementations may parse differently. |
| `docker` | Docker CLI `--env-file` raw assignments. Rejects CR and LF. Use a separate profile for Compose interpolation. |
| `pod` | kubectl `create secret generic --from-env-file` input. Rejects CR and LF. Treat generated manifests as sensitive. |
| `ansible` | JSON mapping accepted as YAML, all keys and values strings. Rejects Jinja template openers. Load into a dedicated task environment mapping and suppress logging. |
| `json` | UTF-8 object with string values. |

File verification compares the complete rendered bytes locally. A reordering or a changed newline counts as a mismatch. No digest of a name, value or plaintext file goes to the API.

## Workload release

Use a separate local member-format key vault for a workload. It requires no human enrollment. The owner checks its public pin through a trusted channel and publishes one nonempty effective snapshot, including secrets, for the explicit service account. A client secret by itself cannot decrypt a release. Keep the workload vault, passwords and Keycloak secret separate from application inputs.

The [Rust implementation](../crypto/core/src/scenario/project/configuration/deployment.rs) reuses the config-v1 packet, HPKE profile and both required signatures. These purposes have distinct signed contexts. All fields are strings in the listed order.

| Purpose | Context | Encrypted content |
|---|---|---|
| `release` | Project ID, set ID, revision, environment ID, owner pin, workload pin, target UUID, Keycloak client ID, subject UUID, release UUID, encrypted revision digest, readiness decision | Sorted effective name-to-value map sealed to the workload |
| `report` | Release UUID, release receipt, instance UUID, mode, challenge UUID, Unix time in seconds | Single JSON digit 0 or 1 sealed to the owner |

New releases require a signed [readiness decision](schemas-v1.md) of `validated` or `unconfigured` and the digest of the current encrypted revision packet. A holder can still verify reports for an older ten-field release. Its readiness is `unavailable`. Publish a fresh release before using the updated workload client.

The release receipt is the config-v1 digest over the signed context and randomized envelope fields. It binds the exact ciphertext, scope and both keys. Deliver the ID and receipt independently from the authenticated owner to the workload. The workload checks this receipt, both pins, the release ID and both owner signatures. The owner verifies the original release against its own key, the saved receipt and the selected set and ID before validating each report with the designated workload keys.

The server checks issuer, subject, client, audience, consume scope, owner and project status, expiry, revocation and the set head. Republishing for one target replaces its previous release for that environment and set. Any revision change disables older releases. The lab lifetime is 24 hours. Previously decrypted copies remain available to anyone who retained them.

## Connected owner workflow and encrypted files

The [Flutter deployment workspace](../apps/flutter/README.md#deploy-a-release-and-check-runtime-observations) uses two distinct file types. Neither is a plaintext environment file.

- A **workload profile** is signed by the owner and encrypted to that owner device using the config-v1 packet purpose `workload-profile`. Its context binds the project UUID, set UUID, environment UUID and owner pin. The protected body records a display name, target UUID, Keycloak client and subject, verified pin and public contact. Opening a profile verifies the scope, signatures and pin. Profiles stay local. An old profile can still contain a retired public key. Verify the current target before publishing.
- A **release bundle** is the exact signed `release` packet for the workload, serialized as JSON. Routing metadata, pins, revision, readiness decision and ciphertext size are visible. Names and values of managed entries are encrypted. The CLI accepts `--bundle FILE` after the instance UUID for fetch, check and run. It obtains the public contacts and current receipt through `GET /v1/releases/{release}/contacts` with the same live access and attestation checks as retrieval. It compares the independently supplied receipt, then verifies and opens the file through the normal workload vault path. The endpoint records a retrieval request. It cannot prove the file was used.

Protect the release file and workload key separately. Online authorization is enforced by the supported CLI. Expiry and withdrawal cannot recall ciphertext or prevent someone holding the necessary decryption material from using retained copies.

The deployment page requests the set title and aggregate readiness only. The portable deployment interface allows overview, enrollment, reopening, publication and owner evidence verification. It excludes plaintext snapshot extraction, workload decryption and report creation. Release history uses service metadata. On inspection the owner verifies the original receipt, signed scope and reports locally. It checks the current revision digest for an active release. Activity, withdrawal and expiry still depend on the service and clocks.

## What was measured

- `fetch` downloads, verifies and decrypts locally, then discards the result. A retrieval event records the API request.
- `run` launches a trusted absolute executable with the managed inputs, without inheriting the caller's environment. It closes stdin and drains both output streams. Mode `exit` records whether the child returned zero. Use a short deployment job. A successful exit cannot establish application readiness.
- `check` compares the checker process's own environment with every managed entry. Presence and exact string equality are required, so a missing key differs from an empty value. Extra host variables and excluded declarations are ignored. Mode `environment` records only the aggregate result. This check cannot inspect another process, cached settings, JVM overrides or fleet coverage.
- The server issues a single-use challenge per release, mode and instance. It accepts a signed report within five minutes and rejects duplicate submissions. The owner checks the signed observation time against its clock and marks observations stale after five minutes, beyond five seconds of future skew or on an inactive release. Timeouts and lost acknowledgments can occur after a child has run. Check the target before retrying.
- The server sees routing metadata, timing, sizes, mode and opaque instance identifiers. Only the owner can open the returned results. The workload sees its own result locally. No public health route, comparison oracle or per-variable hash is exposed.

The owner sees at most the latest 20 reports. Evidence depends on an honest checker, host, clocks and server state. A compromised checker can lie, and a server can withhold information. A workload key may be shared by instances, so their IDs are assertions. An owner can require [fresh TPM quotes](workload-trust.md) for deployment operations. Quotes alone cannot prove application behavior or independent freshness of historical reports.

## Parser regression

From the client root after resolving Dart packages, run these commands with Python 3, kubectl and a local Docker daemon. The test uses an existing local image with `/usr/bin/env` and disables container networking. Set `TEST_IMAGE` to choose another local image.

```sh
python3 -m pip install --target target/format-parsers python-dotenv==1.2.5 PyYAML==6.0.5
PYTHONPATH=target/format-parsers python3 scripts/test_exports.py
```

The test uses PyYAML for the Ansible mapping. It does not execute an Ansible playbook.
