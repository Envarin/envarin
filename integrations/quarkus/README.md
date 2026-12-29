# Generate a schema with Quarkus

The Envarin extension writes `target/envarin-schema.json` during a normal Quarkus application build. It uses the artifact ID as the application identifier. The [build step](deployment/src/main/java/io/envarin/quarkus/SchemaProcessor.java) reads the application’s Jandex index and leaves the JSON outside the runnable JAR. The generator does not start the application, invoke converters, resolve expressions, read deployment values or contact an Envarin server.

**Treat the output as sensitive.** It contains environment variable names, constraints and ordinary annotation defaults. Restrict CI artifact access and review the file privately before sharing it. Use `@EnvarinSecret` for every confidential property. Never put credentials in Java defaults.

## Try the example

Use JDK 21 and Maven 3.9.9. The example uses Quarkus 3.38.2. Run these commands from the Envarin client repository. You can substitute the sibling checkout’s `../envarin-server/mvnw` for `mvn`.

```sh
mvn -f integrations/quarkus/pom.xml clean verify
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
ENVARIN_POC_DEVICE="$PWD/target/release/envarin-device" \
  dart apps/cli/test/quarkus_schema.dart integrations/quarkus/example/target
```

The [example mapping](example/src/main/java/io/envarin/example/ServiceConfig.java) and [injection points](example/src/main/java/io/envarin/example/Worker.java) produce seven rules. The [integration test](../../apps/cli/test/quarkus_schema.dart) imports the generated file through the CLI parser, creates a disposable encrypted owner vault, checks for two missing secrets and supplies synthetic inputs. It starts the packaged application with the validated snapshot and checks that a stricter administrative constraint subsequently blocks readiness.

## Add the extension to another application

Install the extension artifacts into the local Maven repository from this checkout.

```sh
mvn -f integrations/quarkus/pom.xml -pl runtime,deployment -am install
```

Add the runtime dependency to the Quarkus application's POM. Quarkus loads the matching deployment artifact at build time.

```xml
<dependency>
    <groupId>io.envarin</groupId>
    <artifactId>envarin-quarkus</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

For example, declare the connection pool limits and mark the password explicitly.

```java
import io.envarin.quarkus.EnvarinSecret;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import jakarta.validation.constraints.*;

@ConfigMapping(prefix = "service.db")
public interface Database {
    @Min(1) @Max(200) @WithDefault("10") int poolSize();
    @EnvarinSecret @NotBlank @Size(min = 20) String password();
}
```

Build with `./mvnw clean package`. Only consume output from a successful build. Use the connected Envarin CLI from the application directory, replacing SET, ENV and REV with the set ID, environment ID and current revision.

```text
schema-check SET ENV target/envarin-schema.json
schema-import SET REV repository target/envarin-schema.json
readiness SET ENV
```

Generation is automatic. Import is an explicit owner action subject to [change control](../../protocol/change-control.md). The preview checks one environment. The import retains project and environment constraints and checks them against the new contract. Keep the application identifier stable across releases. Read the [schema profile](../../protocol/schemas-v1.md) for rule merging, release history and deployment gates.

## Automate submission

The [GitHub Actions example](envarin-ci.yml) runs a clean build and submits the generated file from a trusted runner. Follow the [CI setup](../../protocol/ci-v1.md) to provision a scoped service account and configure the gate. A changed schema still requires owner publication.

## What becomes a rule

| Declaration | Generated requirement |
|---|---|
| `@ConfigMapping` | Prefix, nested and inherited groups, bean getters, kebab, snake and verbatim naming, `@WithName` and `@WithParentName` |
| `@ConfigProperty` | Explicit field or parameter name, or the canonical declaring class and field name for an unnamed field |
| `@WithDefault`, `defaultValue` | Validated literal defaults for ordinary entries. Secret defaults are rejected. |
| `@EnvarinSecret` | Secret classification on a field, injection parameter, mapping method or group. A marked injection class or method covers its configuration injection points. |
| String, boolean, byte, short, int, long, wrappers, application enums | String, boolean, bounded integer or exact enum names |
| `Optional<T>`, `OptionalInt`, `OptionalLong` | Optional scalar unless a constraint requires a value |
| `@NotNull`, `@NotEmpty`, `@NotBlank`, `@Size` | Presence, Java whitespace and UTF-16 string length rules. Required strings must be nonempty. |
| `@Min`, `@Max`, `@Positive`, `@Negative` and their zero-inclusive variants | Inclusive integer bounds intersected with Java type limits |

For example, `service.db.pool-size` becomes `SERVICE_DB_POOL_SIZE`. Different property names mapping to one environment key fail the build. Identical repeated declarations are coalesced. The ordering is deterministic. See [Quarkus mappings](https://quarkus.io/guides/config-mappings/) and [configuration sources](https://quarkus.io/guides/config-reference/).

## Review boundaries

The extension stops the build with a reason code if it cannot represent a recognized declaration safely. Diagnostics from the generator omit property names and literal values. Review the affected mappings privately.

- `secret-default`, `unsafe-default` and `invalid-default` require removing a credential, expression, empty default or invalid literal.
- `conflicting-declarations`, `dynamic-or-ambiguous-name` and `unnamed-injection` require unambiguous static property names.
- Dynamic maps, collections, optional groups, recursive mappings, external parent interfaces, explicit custom converters and unsupported validation constraints require manual review. Use a hand-authored contract for applications outside this profile.
- The application index covers compiled declarations. Programmatic lookups, framework settings, external dependencies, custom validation providers, globally registered converters and values or aliases in application.properties are outside this scan. Verify them separately. Validation in the application still applies.
- The CLI and Rust engine must support the generated `nonBlank` and `lengthUnit` fields. Earlier clients reject those contracts. The existing 256-rule and 32 KiB import limits apply.
