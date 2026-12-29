# Submit build schemas and gate deployments

Use `ci diff` in pull requests with no credentials. Use `ci submit` on a trusted runner to send a generated contract to the owner, compare it against the current repository layer and gate a deployment. The only successful deployment result is `ready`. Schema submission never publishes a configuration revision.

Use the [GitHub Action](../integrations/github-actions/README.md) to run these checks and verify a separately signed rotation report.

## Build the client

From the client checkout, build the native binaries with Rust and Dart. The scripts use the binaries under `target/release` in this checkout.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
dart compile exe apps/cli/bin/envarin.dart -o target/release/envarin-cli
python3 scripts/test_ci.py
```

## Check a pull request offline

Obtain the approved file independently from the trusted base branch. Build the proposed [Quarkus application](../integrations/quarkus/README.md) to generate its contract. Supply two local JSON or YAML files.

```sh
./scripts/ci.sh diff approved.json target/envarin-schema.json
```

The [Rust comparison](../crypto/core/src/scenario/project/configuration/schema.rs) validates both files. It reports categories without names, defaults or values. Exit 0 means identical or compatible requirements, exit 3 indicates a potentially breaking change and exit 1 indicates an unavailable comparison. This check has no environment data and cannot authorize deployment.

The comparison conservatively flags application changes, removals, type or secrecy changes, changed defaults, new required inputs without defaults, required upgrades, tighter numeric or string bounds, new nonblank rules and removed enum choices. A new optional field or a relaxed limit is usually compatible. Compatibility describes changes to the declared requirements. An existing untyped value can still conflict with a new optional rule. Owner preview checks actual inputs.

## Authorize a build service

Use a dedicated Keycloak service account with the API audience and `envarin.schema` scope. Create a separate vault for the pipeline on a trusted machine. The vault uses the existing machine key format. Keep the root password offline and the runner's device unlock password separate from its OAuth client secret.

```sh
mkdir -p .poc
./scripts/identity.sh init member .poc/ci
./scripts/identity.sh add member .poc/ci runner
./scripts/workload.sh key .poc/ci runner .poc/ci.public
```

Transfer the public file to the set owner and compare the machine pin through an independent trusted channel. In the connected owner CLI, use the set ID, current revision, environment ID, client ID, Keycloak subject UUID, pin and public file.

```text
ci-authorize SET REV ENV CLIENT SUBJECT MACHINE_PIN .poc/ci.public
ci-grants SET
```

Give the returned owner pin to the pipeline through protected configuration. The grant discloses the **repository schema**, including names and ordinary defaults, plus one aggregate readiness bit. Limit this role to trusted repository readers. It excludes environment entries, deployment secrets and administrative policy layers. The owner can authorize an empty set for the first import.

## Submit after a trusted build

```sh
./scripts/ci.sh submit .poc/ci runner ISSUER API CLIENT SET ENV OWNER_PIN BUILD_SHA target/envarin-schema.json
```

Pass a lowercase 40- or 64-character commit identifier. Supply the device password and then the Keycloak client secret on separate lines through private stdin. Interactive runs use hidden prompts. Keep credentials out of process arguments. The runner signs its build identifier and encrypted contract. The identifier is a runner assertion. The CLI does not establish source or artifact provenance independently.

| Exit | Result | Pipeline action |
|---|---|---|
| 0 | `ready` | Exact installed contract and a passing owner or delegated Agent check. Require the same revision when deploying. |
| 1 | Unavailable | Stop. Check file validity, credentials, pin, revision, network or grant. |
| 2 | `pending` | Initial or compatible changed contract. Await owner publication. |
| 3 | `incompatible` | Inspect the reported changes and coordinate a migration. |
| 4 | `blocked` | The current contract matches but its effective configuration failed validation. |
| 64 | Invalid invocation | Correct the command arguments. |

A successful submission prints one JSON record with the status, compatibility, change categories, revision, build, submission UUID and receipt. Preserve this record for the owner. Never infer success from a receipt alone. Even a formatting-equivalent change that alters the parsed object, such as a reordered enum array, requires review. YAML comments and map order do not affect equality.

For a separate deployment stage, repeat the submission with the exact build artifact and append `--revision REV` from the selected workload release. A different signed revision fails before submission. Run only a matching [workload release](deployment-v1.md) after the gate passes. The deployment client independently verifies the release receipt. Readiness is a point-in-time check and says nothing about runtime observations.

## Review and publish

Use the trusted build output to select the submission and receipt. Confirm its build ID and inspect the corresponding source changes. The owner CLI independently verifies the machine signature and recomputes compatibility and environment readiness locally.

```text
ci-submissions SET
ci-review SET SUBMISSION RECEIPT
ci-apply SET REV SUBMISSION RECEIPT
```

An incompatible update requires an explicit `--accept-breaking` on `ci-apply`. Changing the application ID or downgrading an existing secret is rejected by this import path even with the flag. Existing [approval requirements](change-control.md) and [strict environment policies](schemas-v1.md) apply to the entire set. A pending vote leaves the current revision unchanged.

For automatic renewal, [enroll a customer-operated Agent](agent-v1.md) in `refresh` mode. It checks each new revision and sends a fresh baseline to the same pinned runner. The runner also seals a candidate copy to the Agent for the owner's independent preview. Re-run `ci-review` after the next poll to see it. Use `agent-remove` to end delegation.

For manual grants, after a configuration or schema revision changes, run `ci-authorize` for the new revision and retry the build. The set, environment, client and owner pin can stay the same. A replacement authorization revokes the previous one for this service and environment. Grants expire after seven days in the lab. Use `ci-revoke SET GRANT` for immediate withdrawal. Revocation cannot erase a contract already read by a runner.

## Wire profile and trust boundary

The [CI engine](../crypto/core/src/scenario/project/configuration/ci.rs) reuses the signed and encrypted configuration packet profile. All context fields are strings.

| Purpose | Signed context in order | Encrypted content |
|---|---|---|
| `ci-grant` | Project, set, revision, environment, owner pin, machine pin, client, subject, grant ID, revision packet digest | Repository contract or null and readiness bit sealed to the runner |
| `ci-submission` | Grant ID, grant packet receipt, submission ID, build SHA | Candidate contract sealed to the owner |

The server sees routing identifiers, build IDs, sizes, timing and randomized packet receipts. It checks access and current revision again when accepting a submission. The CLI verifies the owner pin, signatures, recipient and receipt and derives the result locally. The server is trusted for freshness and revocation. A compromised runner could bypass its own workflow or lie about a build. Enforce protected deployment jobs and retain independent workload permissions.

## GitHub Actions example

Copy [the workflow template](../integrations/quarkus/envarin-ci.yml) into the application's `.github/workflows` directory. It uses [GitHub checkout](https://github.com/actions/checkout), a protected `envarin-ci` environment and a dedicated trusted runner labeled `envarin-ci`. Provision the two client binaries and script under `/opt/envarin`, the runner vault at `/var/lib/envarin/ci`, and the Quarkus extension in the runner’s Maven repository. Set the six variables and two secrets referenced in the template. Limit this runner to trusted builds. Keep untrusted pull request code on separate runners with no vault or credentials.

The template builds and submits on main and supports a manual rerun. It leaves deployment to the application's existing delivery steps. No schema file is uploaded as a GitHub artifact.
