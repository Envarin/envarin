# Envarin clients and protocol

This repository contains a runnable **encryption proof of concept**. The Rust engine runs through a shared Dart API in a CLI and a Flutter app. The demos create fresh keys. The native identity CLI can also keep encrypted keys across runs. **Never use actual credentials or customer data.** The cross-platform demo compiles its [synthetic fixture](protocol/fixtures/restricted-v1.json) into the binaries. The independent-device scenario generates sample values inside the participating processes.

## Run the CLI

From the repository root with Rustup, a native compiler and Dart installed, run the following command on macOS or Linux.

```sh
./scripts/demo.sh
```

The owner invites a second client without encrypting the revision again. The deployment should verify production entry `a` at revision 2. Staging, the previous revision and entry `b` should remain inaccessible. A separate developer key opens only the answer to a predefined comparison.

- `./scripts/demo.sh --json` prints the verification report.
- `./scripts/demo.sh --store` prints the randomized signed store. Inspect it for routing metadata and encrypted fields. The keys disappear at process exit, so the file cannot be reopened later.

The script builds Rust in release mode, resolves the locked Dart packages and sets `ENVARIN_POC_LIBRARY` for the process. The first run downloads dependencies. No backend or account is required.

## Provision a workload device

Use [protected workload devices](integrations/protection/README.md) to create and reopen a device through TPM 2.0, PKCS#11, AWS KMS, Azure Key Vault or Google Cloud KMS. Combine the device with Kubernetes or GitHub Actions federation to omit both Envarin and Keycloak passwords. The operator still verifies the public fingerprint and grants access.

Use [fleet management](protocol/fleet.md) for reusable baselines, ordered groups, canary waves, automatic pauses and centralized health reporting.

See [continuous trust monitoring](protocol/workload-trust.md) for deployment, Agent, CI and audit witness policies, [independent TPM verification](integrations/protection/VERIFICATION.md), suspension and device replacement. The [mTLS rollout guide](integrations/protection/ROLLOUT.md) covers manufacturer CRLs, signed baselines and controlled OS updates.

## Rotate secrets

Use [workload identities and Vault database leases](protocol/workload-identity.md) for per-process credentials.

See [PostgreSQL, Vault and Kubernetes integration](integrations/rotation/README.md) for credential delivery and recovery. The [GitHub Action](integrations/github-actions/README.md) checks schemas and verifies signed rotation reports.

For unattended rotation of provider-managed credentials, see [Agent rotation](protocol/agent-rotation.md). The [secret rotation guide](protocol/secret-rotation.md) describes the customer-side coordinator, expiration policies, provider adapter and signed deployment evidence.

## Review access

Use the [access review walkthrough](protocol/access-reviews.md) to set separate schedules for users, suppliers and service accounts, sign decisions and retire overdue grants.

## Simulate a supplier deployment

Run the native [independent-device scenario](protocol/independent-devices.md) on macOS or Linux with the same CLI prerequisites.

```sh
./scripts/scenario.sh
./scripts/scenario.sh --json
```

This starts separate devices for the owner, supplier writer, approver, developer, deployment workload and owner recovery custodian. Check that the deployment gets exactly one production entry, the developer receives only a comparison and the recovery device can still open the data when the supplier and primary owner go offline. The native workflow requires both Ed25519 and ML-DSA-65 signatures. Two independent three-of-five runs compare ordinary reconstruction on a new device with release to a pre-enrolled standby. Only the latter keeps the data key encrypted through reconstruction. Its temporary encrypted vault is reopened after a process restart and removed when the scenario finishes.

## Manage a local test identity

Run `./scripts/identity.sh --help` for the native commands. The [recovery and identity guide](protocol/recovery-and-identity.md) covers enrollment, separate passwords, local revocation and the consequences of losing a standby. Use an isolated directory and synthetic credentials.

## Sign in and switch relationships

The [native CLI](apps/cli/lib/connect.dart) opens a Keycloak authorization-code flow in the system browser with PKCE S256. Use a matching Community server checkout. The following command starts a temporary local lab, creates separate direct and organization vaults, and opens an interactive session.

```sh
cd ../envarin-server
./mvnw verify
python3 examples/lab/run.py --client ../envarin --interactive
```

For an existing lab with a trusted issuer and API, use `./scripts/connect.sh <issuer> <API-origin>`. Read the [member-v1 guide](protocol/member-v1.md) for enrollment, switching, revocation and trust boundaries. This native profile does not change the Flutter demo.

## Administer projects and approve a recipient

Start the empty three-account lab from a matching Community server checkout with `python3 examples/lab/run.py --client ../envarin --workspace`. Follow `examples/lab/administration.md` there and enter `help` in the connected CLI. The [project profile](protocol/project-v1.md) binds manual verification and approval to an exact environment, identity, device and encrypted revision. The holder rewraps one key. The recipient returns a signed acknowledgment after local decryption.

## Manage encrypted configuration

After provisioning, use the [configuration profile](protocol/configuration-v1.md) in the connected native CLI. Follow `examples/lab/configuration.md` in the matching server checkout. The owner can create a set, define base entries and environment overrides, inspect historical revisions and share an encrypted view with a verified device. A write-only recipient can submit a replacement for owner review. Each edit requires an explicit refresh of shares.

## Share inputs across services

Use [encrypted references](protocol/references-v1.md) to include a shared set or a selected entry in another set. Choose live, pinned or environment-default behavior. The owner client resolves dependencies on save. Use `preview` before a reference change to see the affected set IDs. Follow `examples/lab/references.md` in the matching server checkout.

## Review configuration changes

Use [change control](protocol/change-control.md) to require encrypted commit messages or independent votes before publication. Environment rules also apply to changes propagated from shared sets. The connected CLI supports redacted review, explicit publication and rollback as a new revision. See `examples/lab/changes.md` in the matching server checkout.

## Validate a deployment

Use [typed schemas](protocol/schemas-v1.md) to preview repository requirements, add tighter administrative rules and check readiness before exporting or publishing. The owner device validates resolved values locally. Follow `examples/lab/schemas.md` in the matching server checkout.

### Generate a Quarkus schema

The [Quarkus extension](integrations/quarkus/README.md) generates a repository contract from compiled configuration annotations during packaging. The example includes nested mappings, defaults, Bean Validation constraints and explicit secret markers. Its integration test starts a Quarkus application using an Envarin deployment snapshot.

## Witness audit history independently

Use the [audit guide](protocol/audit-v1.md) to run a dedicated customer observer, retain signed project history, compare checkpoints offline and require a fresh independent view before validation. See [retention and legal holds](protocol/audit-retention.md) for owner authorization and offline archive checks. The [backup protocol](protocol/backup-v1.md) covers encrypted database recovery and independent rollback checks. [Threshold recovery](protocol/backup-v2.md) supports separate administrators, scheduled capture and isolated exercises. See [key epochs](protocol/backup-v2.md#key-epochs-and-migration) for backup key replacement and [configuration rekeying](protocol/configuration-v1.md#re-encrypt-a-configuration-revision) for owner revision migration.

## Run the customer-operated Agent

Use the [Agent guide](protocol/agent-v1.md) to enroll a dedicated validator, pin approval requirements and a trusted revision, refresh CI grants automatically and check signed readiness before publishing. See `examples/lab/agent.md` in the matching server checkout for the integration test.

## Gate a CI/CD build

Use the [CI guide](protocol/ci-v1.md) to compare schemas offline, submit an encrypted contract from a trusted runner and check the approved revision before deployment. The [Quarkus workflow template](integrations/quarkus/envarin-ci.yml) demonstrates automatic submission. Follow `examples/lab/pipeline.md` in the matching server checkout for a disposable integration test.

## Deliver and verify a release

Read the [delivery profile](protocol/deployment-v1.md) and follow `examples/lab/deployment.md` in the matching server checkout. The interactive CLI supports private local exports and file comparisons. A dedicated workload can retrieve a release, run a deployment job or compare its local environment and return encrypted evidence. Build the standalone workload CLI first.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
dart compile exe apps/cli/bin/envarin.dart -o target/release/envarin-cli
./scripts/workload.sh --help
```

## Try the Flutter workspace

For a connected workspace, follow the [Keycloak and Quarkus setup](apps/flutter/README.md#connected-workspace). The launcher builds both clients against a disposable lab using temporary public URLs. For an existing installation use [the client environment template](apps/flutter/.env.example).

The commands below open a temporary offline demo with synthetic entries. Use **Compare** to check two environments, or choose **Encryption lab** and **Run experiment** for the original grant demonstration. Use fictitious data only.

On a Mac with Xcode and Flutter installed, build the local app for the host CPU. The build script verifies the local signature and runs the packaged app’s self-test.

```sh
./scripts/macos.sh
open "apps/flutter/build/macos/Build/Products/Release/Envarin Lab.app"
```

For the browser, build the Rust module first. The script installs the matching wasm-bindgen CLI under the ignored `.poc/` directory on first use. Rebuild the module whenever the Rust code or fixture changes.

```sh
rustup target add wasm32-unknown-unknown --toolchain 1.95.0
./scripts/web.sh
cd apps/flutter
flutter pub get --enforce-lockfile
flutter build web --no-pub --no-web-resources-cdn
python3 -m http.server 8080 --bind 127.0.0.1 --directory build/web
```

Open [the local workspace](http://127.0.0.1:8080/) and stop the server with Ctrl+C when finished.

## Inspect cryptographic health

Run `crypto-health PROJECT [LOCAL_POLICY_FILE]` from the owner console. The [inventory guide](protocol/crypto-health.md) explains scope, policy overrides, device age and migration coverage.

See [security notifications and incident response](protocol/incidents-v1.md) for scoped health feeds, signed acknowledgements, escalation and verified closure.

## Reproduce the checks

Run these commands from the repository root. The matrix requires the Wasm target above, Flutter, Chrome and Python 3. It builds both libraries and starts an ephemeral loopback test broker. The three peers are the Dart VM, Flutter's native test shell and Flutter in Chrome.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
python3 scripts/matrix.py
```

To include the [independent transcript checks](protocol/wire.md), run `./scripts/verify.sh` in place of the matrix command. It also checks a frozen vector and a live standby exchange. Run `python3 verify/identity_cli.py` for a terminal test with temporary passwords.

For the native UI test after the matrix, set the library path as below. On Linux change `.dylib` to `.so`.

```sh
export ENVARIN_POC_LIBRARY="$PWD/target/release/libenvarin_bridge.dylib"
cd apps/flutter
flutter analyze --no-pub
flutter test --no-pub test/lab_test.dart
```

See the [experiment record](protocol/README.md) for what passed, the trust assumptions and remaining work. Builds are independent of private repositories.

| Directory | Responsibility |
|---|---|
| `apps/agent/` | Customer-operated validation, CI refresh and audit witnessing |
| `apps/cli/`, `apps/flutter/` | Command line and Flutter lab |
| `packages/crypto/` | Shared Dart experiment API, native FFI and browser adapters |
| `crypto/core/`, `crypto/bridge/` | Rust engine and transport bindings |
| `protocol/` | Synthetic inputs, expected results and compatibility notes |
| `verify/` | Independent transcript and interactive CLI checks |
| `integrations/` | Reserved for framework adapters |
