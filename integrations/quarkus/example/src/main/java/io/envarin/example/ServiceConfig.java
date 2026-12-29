package io.envarin.example;

import java.util.Optional;

import io.envarin.quarkus.EnvarinSecret;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import io.smallrye.config.WithName;
import io.smallrye.config.WithParentName;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;

@ConfigMapping(prefix = "service")
public interface ServiceConfig {
    enum Level { INFO, WARN, ERROR }

    @Valid @WithName("db") Database database();
    @Valid @WithParentName Logging logging();
    Optional<String> region();

    interface Database {
        @Min(1) @Max(200) @WithDefault("10") int poolSize();
        @EnvarinSecret @NotBlank @Size(min = 20) String password();
    }

    interface Logging {
        @WithDefault("INFO") Level logLevel();
    }
}
