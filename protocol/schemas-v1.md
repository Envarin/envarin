# Typed configuration and deployment readiness

An application can use an ordinary set without installing a schema. For a typed set, keep a contract such as `envarin.yaml` in the application repository. Anyone with repository access can read this file. Keep credentials and sensitive examples out of it.

```yaml
schemaVersion: 1
application: example-api
variables:
  DB_POOL_SIZE:
    type: integer
    minimum: 1
    maximum: 200
    default: 10
  DB_PASSWORD:
    type: string
    required: true
    secret: true
    minLength: 20
  LOG_LEVEL:
    type: enum
    values: [DEBUG, INFO, WARN, ERROR]
```

Quarkus applications can [generate the repository file](../integrations/quarkus/README.md) during packaging. Review the generated output with the same care as a handwritten schema.

## Connected Flutter workspace

On the [Schemas page](../apps/flutter/README.md#check-schemas-and-deployment-readiness), owners can import a repository definition, edit administrative rules, remove a layer and inspect historical readiness. The CLI and Flutter use the same bounded YAML and JSON parser. Quote large decimal bounds beyond the exactly representable JavaScript integer range when using the web app. Use a local file from a trusted checkout. The editor shows the input document while it is being edited.

The owner-only `schema_view` operation opens an authenticated revision locally. It adds rule names, types, sources, effective bounds, entry origins, layer metadata and editable administrative declarations to the ordinary assessment. Installed defaults and actual entry values are omitted. Administrator-defined enum choices are part of the editable definitions. This projection stays on the device. CI, workload and CLI readiness reports retain their opaque rule positions.

Preview prepares a signed candidate batch through the same resolution and publication checks as the CLI. Invalid strict changes and conflicts stop before submission. Global previews evaluate every listed environment. Selecting a different environment reads the same candidate packet. Submission uses the reviewed batch, including its original parent digests. Existing change control and stale-write checks apply.

## CLI owner workflow

Use the connected CLI on the owner device. Supply the set UUID, current revision and environment UUID. Each successful import replaces only the named layer. Use `history SET` to check the revision after publication.

| Command | Effect |
|---|---|
| `schema-check SET ENV envarin.yaml` | Preview a repository contract against current inputs and administrative rules in one environment. The candidate has revision 0. Nothing is saved. |
| `schema-import SET REV repository envarin.yaml` | Install the technical requirements from the checked-out file. |
| `schema-import SET REV project project.yaml` | Apply administrative requirements to this application set across the project’s environments. Other sets are independent. |
| `schema-import SET REV ENV production.yaml` | Add requirements specific to this environment. |
| `schema-remove SET REV repository\|project\|ENV` | Remove one layer if the others still form a valid policy. |
| `readiness SET ENV [REV]` | Check the current or historical encrypted snapshot. Inspect `ready`, `status`, `layers`, `strict` and `issues`. |

Imports and removals pass through [change control](change-control.md). Repository and project changes have scope `all`. An environment change uses its UUID. A pending proposal leaves the published revision unchanged. Rollback restores values and references while retaining current policies. The client imports a local file explicitly. It does not fetch Git branches or attest the authorship of the file.

## Layering

Each layer uses the same version and application identifier. A project rule may omit an inherited type. The first occurrence of each variable must declare one. A project can also start with an administrative contract alone. A later rule can introduce additional variables. Unlisted entries remain allowed.

```yaml
# project.yaml
schemaVersion: 1
application: example-api
variables:
  DB_POOL_SIZE: {minimum: 5, maximum: 100}
  DB_PASSWORD: {minLength: 24}
  LOG_LEVEL: {values: [INFO, WARN, ERROR]}
```

```yaml
# production.yaml
schemaVersion: 1
application: example-api
strict: true
variables:
  DB_POOL_SIZE: {minimum: 10, maximum: 50}
  DB_PASSWORD: {minLength: 28}
  LOG_LEVEL: {values: [WARN, ERROR]}
```

The [Rust engine](../crypto/core/src/scenario/project/configuration/schema.rs) intersects ranges and enum sets in repository, project, environment order. A wider bound leaves the tighter one intact. An empty intersection, mismatched type, invalid inherited default or explicit downgrade of `required` or `secret` blocks installation. A variable marked secret requires a secret entry. A schema never reclassifies or redistributes an existing ordinary value.

| Type | Accepted input |
|---|---|
| `string` | Text with optional inclusive `minLength`, `maxLength`, `lengthUnit` and `nonBlank` |
| `integer` | Signed 64-bit decimal integer with optional inclusive `minimum` and `maximum` |
| `port` | Integer from 1 through 65535, optionally constrained further |
| `boolean` | Literal `true` or `false` |
| `enum` | Exact match from the nonempty list of strings in `values` |
| `ip` | IPv4 or IPv6 address |
| `json` | A JSON value accepted by serde_json, supplied as text |

String bounds default to `lengthUnit: scalar`, which counts Unicode scalar values. Java Bean Validation counts UTF-16 code units, so the Quarkus generator uses `lengthUnit: utf16`. Each layer retains its own units. For example, an emoji outside the basic multilingual plane counts as one scalar and two UTF-16 units. Both bounds must hold. The `nonBlank: true` constraint uses Java whitespace rules and rejects empty strings. A stricter layer cannot switch it off.

The CLI accepts one YAML or JSON mapping up to 32 KiB. Quote ambiguous string literals. Negative bounds travel as decimal strings. The profile admits up to 256 effective rules and the complete owner document still has the 48 KiB packet limit. Unknown rule fields and executable expressions are unsupported.

## Deployment checks

Validation uses the effective view after inheritance, exclusions, overrides and [references](references-v1.md). A required value must be present. Use `minLength` to forbid an empty string. Only the repository may supply ordinary defaults. A default fills a missing declaration in the final deployment snapshot, including export grants. It never replaces explicit empty values, unset secrets or exclusions. Defaults do not create editable entries or propagate through references.

- `validated` means the nonempty snapshot passed its installed rules.
- `unconfigured` means a nonempty snapshot can deploy with no applicable contract.
- `blocked` means the client cannot issue an export grant, export a file or publish a workload release. Empty snapshots and embedded NULs also block delivery.

By default, the owner can save incomplete work. Classification errors and inconsistent policies always block saves. With `strict: true` in the environment layer, the whole transaction fails if a changed set violates that environment’s rules, including a consumer updated through a live reference. Enable strict mode after setup. To require strict checks without adding constraints, supply `variables: {}` alongside an existing contract.

Diagnostics contain the layer, code and one-based rule position in alphabetic order. For contract errors count within the offending layer. For value errors count across the merged rules. Zero indicates a document or deployment issue. Validation does not print names, input values or parser source excerpts.

Each imported layer records its installation revision inside the encrypted set. The encrypted entry field becomes `validated` so clients unaware of schemas cannot silently discard them. [Release packets](deployment-v1.md) bind the holder's decision and the digest of that signed encrypted revision. The server sees the decision and checks the signed binding against the current head. It trusts the authorized holder to run the validator. It cannot independently evaluate the encrypted values or detect a dishonest holder who signs a false result.

Use `reports SET RELEASE RECEIPT` for the verified publication decision and `readiness SET ENV REV` to recheck the selected historical snapshot. A newer revision disables fresh retrieval under the existing revocation policy. It leaves already running processes and their historical decisions unchanged. Runtime observations are separate and can remain unavailable.
