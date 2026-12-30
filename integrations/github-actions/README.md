# Envarin checks for GitHub Actions

This [composite action](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#runs-for-composite-actions) has four modes. Use a trusted Linux or macOS runner with Python 3 and matching native `envarin-cli` and `envarin-device` binaries in an absolute directory. Build them following the [CI guide](../../protocol/ci-v1.md). The action never downloads executables. Replace `FULL_COMMIT_SHA` with the reviewed commit containing this action after publication.

All checks expose a sanitized `status` and, where applicable, `revision`. A nonzero exit fails the step. Keep that failure blocking. Restrict changes to the workflow and runner configuration. Run untrusted builds separately from jobs with secrets, and never trust a binary or base contract supplied by a pull request.

## Offline compatibility

Provide two existing schema files. Obtain the baseline from a trusted source. The offline check needs no device, client secret or Agent access.

```yaml
- uses: Envarin/envarin/integrations/github-actions@FULL_COMMIT_SHA
  with:
    mode: diff
    bin: /opt/envarin/bin
    base: approved/schema.json
    schema: target/envarin-schema.json
```

## Submit a trusted build

Use a protected runner and GitHub environment on a trusted push or manual dispatch. The action passes the device password and client secret to the CLI on stdin. Supply only the dedicated CI identity. Keep its vault and profile outside the checkout. The profile is trusted routing information and must be writable only by the runner administrator.

```json
{
  "directory":"/srv/envarin/ci",
  "label":"runner",
  "issuer":"https://login.example.invalid/realms/customer",
  "api":"https://api.example.invalid",
  "client":"schema-ci",
  "set":"SET_UUID",
  "environment":"ENV_UUID",
  "owner_pin":"TRUSTED_OWNER_PIN"
}
```

```yaml
- uses: Envarin/envarin/integrations/github-actions@FULL_COMMIT_SHA
  env:
    ENVARIN_DEVICE_PASSWORD: ${{ secrets.ENVARIN_CI_PASSWORD }}
    ENVARIN_CLIENT_SECRET: ${{ secrets.ENVARIN_CI_CLIENT_SECRET }}
  with:
    mode: submit
    bin: /opt/envarin/bin
    schema: target/envarin-schema.json
    profile: /etc/envarin/ci-profile.json
    revision: ${{ vars.APPROVED_RELEASE_REVISION }}
```

Only `ready` succeeds. Submission pins the build to GITHUB_SHA. Use a required revision from the intended release when gating deployment. Omit the revision to submit for review against the current head. A submission never publishes a configuration revision.

## Federate a protected workflow

Use `submit-oidc` with the same protected runner profile. Configure Keycloak with the GitHub issuer, the exact approved subject and the profile's issuer URL as the audience. The server checkout's `federation/README.md` describes provisioning. Grant [GitHub OIDC permission](https://docs.github.com/en/actions/reference/security/oidc) only to the trusted job. By default the device password unlocks the CI signing device. The protected runner option below omits this password. Never supply the Keycloak client secret in this mode.

```yaml
permissions:
  contents: read
  id-token: write

steps:
  - uses: Envarin/envarin/integrations/github-actions@FULL_COMMIT_SHA
    env:
      ENVARIN_DEVICE_PASSWORD: ${{ secrets.ENVARIN_CI_PASSWORD }}
    with:
      mode: submit-oidc
      bin: /opt/envarin/bin
      schema: target/envarin-schema.json
      profile: /etc/envarin/ci-profile.json
      revision: ${{ vars.APPROVED_RELEASE_REVISION }}
```

The action requests a fresh GitHub.com token for each submission. It passes the assertion through private stdin and forwards no GitHub request credentials to the CLI. The request targets an HTTPS Actions service host and refuses redirects. The action allows push and manual dispatch events only. Enforce the repository, workflow and branch or environment through GitHub protections and the exact identity provider subject. Do not rely on the event check alone. A token request failure or rejected assertion fails the gate without a secret fallback.

### Use a protected CI signing device

When a matching Schema CI device is open, Flutter includes `device_profile` and `device_profile_sha256` in the runner profile. Use a reviewed action commit and matching CLI that support both fields. The latter is the lowercase 64-character SHA-256 of the exact device profile. The action passes it to the CLI to check before helper startup. Keep the runner profile and CLI under administrator control, outside the checkout. The runner must independently supply access to its TPM, token or cloud provider. The GitHub job assertion is reserved for Keycloak.

On a dedicated trusted runner, [provision a device](../protection/README.md) with purpose `ci` and the same directory, label, issuer, API and client as the runner profile. Have the owner verify its pin and issue the CI grant. Add `"device_profile": "/etc/envarin/ci-machine.json"` to the operator-managed runner profile. In the example above remove the `ENVARIN_DEVICE_PASSWORD` environment entry entirely and keep `mode: submit-oidc`. Do not pass an empty password variable. The only CLI stdin line is the job assertion. The GitHub request token stays in the Action process.

Keep the runner, checkout permissions, profile paths and helper outside untrusted contributors' control. Choose a provider that the runner can use unattended. AWS KMS requires a separately mounted STS identity. The Action requests only the Keycloak assertion.

## Verify provider rotation before deployment

Run the following on the customer Agent host after at least one [provider rotation](../rotation/README.md) has completed. Obtain the commit, run ID and attempt for this workflow through a trusted integration. The host chooses the assignment and all connection parameters. Only the build and run coordinates vary. Pass the Agent password and service secret through private stdin.

```sh
./scripts/agent.sh attest DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE \
  "$GITHUB_SHA" "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" > rotation.json
```

After exit 0 transfer the report to the runner through an existing artifact channel and check it immediately. This action verifies the report locally. It does not contact the customer Agent or start a rotation. For automated use, arrange the request and response through your deployment controller. Keep the Agent vault and provider credentials off the runner.

```yaml
- uses: Envarin/envarin/integrations/github-actions@FULL_COMMIT_SHA
  with:
    mode: rotation
    bin: /opt/envarin/bin
    report: rotation.json
    agent-pin: ${{ vars.ROTATION_AGENT_PIN }}
    assignment: ${{ vars.ROTATION_ASSIGNMENT }}
    revision: ${{ vars.ROTATION_SET_REVISION }}
```

Pin the Agent public fingerprint, assignment UUID and revision of the provider handle set through protected configuration. The Agent checks its live authorization, journal, current generation, old credential revocation and every workload observation before signing. The report expires at the earliest of 60 seconds, the renewal deadline or the assignment expiry. It can be verified multiple times in that same workflow attempt during this interval. A later revocation cannot invalidate an already issued offline report before its expiry. Synchronize clocks and mint a new report for each attempt.

Run `python3 -m unittest discover -s integrations/github-actions` after building the CLI. The matching server lab tests the signed report with the actual Agent, including changed run attempts and forged report contents.

### Attested CI submissions

For `submit` and `submit-oidc`, enroll the runner with [purpose ci](../../protocol/workload-trust.md) and add this property to the trusted runner profile. Keep the profile and executables outside the source checkout. Use a self-hosted runner with the approved TPM. Omit `verifier` only when the owner has not pinned an independent verifier.

```json
{
  "attestation": {
    "helper": "/opt/envarin/quote.py",
    "ak": "0x81000011",
    "pcrs": "7",
    "verifier": "/opt/envarin/relay"
  }
}
```

The runner obtains fresh evidence for grant retrieval and submission. For infrequent jobs use a silence window of zero or schedule trusted runs often enough to meet the deadline. The offline checks of signed rotation reports do not contact the coordinator.
