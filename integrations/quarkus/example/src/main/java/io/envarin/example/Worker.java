package io.envarin.example;

import java.util.OptionalInt;

import io.envarin.quarkus.EnvarinSecret;
import io.quarkus.runtime.QuarkusApplication;
import io.quarkus.runtime.annotations.QuarkusMain;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** Synthetic command-mode consumer for the CLI integration test. */
@QuarkusMain
public class Worker implements QuarkusApplication {
    @ConfigProperty(name = "worker.enabled", defaultValue = "true")
    boolean enabled;

    @EnvarinSecret @ConfigProperty(name = "worker.token")
    String token;

    private final ServiceConfig config;
    private final OptionalInt retries;

    @Inject
    public Worker(@ConfigProperty(name = "worker.retries") OptionalInt retries, ServiceConfig config) {
        this.retries = retries;
        this.config = config;
    }

    @Override
    public int run(String... args) {
        boolean valid = enabled && retries.isEmpty() && !token.isBlank()
                && config.database().poolSize() == 42 && config.database().password().length() == 20
                && config.logging().logLevel() == ServiceConfig.Level.INFO && config.region().isEmpty();
        return valid ? 0 : 1;
    }
}
