package io.envarin.quarkus;

import java.io.IOException;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.config.*;
import jakarta.validation.constraints.*;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.config.spi.Converter;
import org.jboss.jandex.Index;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SchemaGeneratorTest {
    private static byte[] generate(Class<?>... classes) throws IOException {
        return new SchemaGenerator(Index.of(classes)).generate("sample-api");
    }

    private static JsonNode rules(Class<?>... classes) throws IOException {
        return new ObjectMapper().readTree(generate(classes)).get("variables");
    }

    private static void review(String code, Class<?>... classes) {
        var failure = assertThrows(IllegalArgumentException.class, () -> generate(classes));
        assertEquals("Envarin schema requires review (" + code + ")", failure.getMessage());
        assertNull(failure.getCause());
    }

    enum Level { WARN, INFO }
    interface Base { @Positive OptionalLong timeout(); }
    interface Database {
        @Min(1) @Max(200) @WithDefault("10") int poolSize();
        @EnvarinSecret @NotBlank @Size(min = 20, max = 80) String password();
    }
    interface Logging { @WithDefault("INFO") Level logLevel(); }

    @ConfigMapping(prefix = "app")
    interface Settings extends Base {
        @WithName("db") Database database();
        @WithParentName Logging logger();
        Optional<String> region();
        @NegativeOrZero short offset();
        @WithDefault("false") boolean enabled();
    }

    @Test
    void groupsDefaultsConstraintsAndOptionalValues() throws Exception {
        var result = rules(Settings.class, Base.class, Database.class, Logging.class, Level.class);
        assertEquals(7, result.size());
        var pool = result.get("APP_DB_POOL_SIZE");
        assertEquals(1, pool.get("minimum").intValue());
        assertEquals(200, pool.get("maximum").intValue());
        assertEquals("10", pool.get("default").asText());
        assertFalse(pool.get("required").booleanValue());
        var password = result.get("APP_DB_PASSWORD");
        assertTrue(password.get("secret").booleanValue());
        assertTrue(password.get("required").booleanValue());
        assertTrue(password.get("nonBlank").booleanValue());
        assertEquals("utf16", password.get("lengthUnit").asText());
        assertEquals(20, password.get("minLength").intValue());
        assertEquals(80, password.get("maxLength").intValue());
        assertEquals("[\"INFO\",\"WARN\"]", result.get("APP_LOG_LEVEL").get("values").toString());
        assertFalse(result.get("APP_REGION").get("required").booleanValue());
        assertFalse(result.get("APP_TIMEOUT").get("required").booleanValue());
        assertEquals(1, result.get("APP_TIMEOUT").get("minimum").intValue());
        assertEquals(0, result.get("APP_OFFSET").get("maximum").intValue());
        assertEquals("boolean", result.get("APP_ENABLED").get("type").asText());
    }

    @ConfigMapping(prefix = "api", beanStyleGetters = true, namingStrategy = ConfigMapping.NamingStrategy.SNAKE_CASE)
    interface Beans { boolean isPublicService(); String getHostName(); }
    @ConfigMapping(prefix = "a", namingStrategy = ConfigMapping.NamingStrategy.VERBATIM)
    interface Verbatim { String serviceName(); }
    @ConfigMapping(prefix = "key")
    @EnvarinSecret
    interface Keys { String token(); }

    @Test
    void honorsSmallRyeNamingAndProducesDeterministicBytes() throws Exception {
        assertArrayEquals(generate(Beans.class, Verbatim.class), generate(Verbatim.class, Beans.class));
        var variables = rules(Beans.class, Verbatim.class, Keys.class);
        assertTrue(variables.has("API_PUBLIC_SERVICE"));
        assertTrue(variables.has("API_HOST_NAME"));
        assertTrue(variables.has("A_SERVICENAME"));
        assertTrue(variables.get("KEY_TOKEN").get("secret").asBoolean());
    }

    static class Injection {
        static { if (true) throw new AssertionError("Application initialized"); }
        @ConfigProperty(name = "worker.threads", defaultValue = "2") @Positive int threads;
        @ConfigProperty Optional<String> inherited;
        Injection(@EnvarinSecret @ConfigProperty(name = "worker.token") String value) {}
        void set(@ConfigProperty(name = "worker.override") Optional<Integer> override) {}
    }

    @Test
    void indexesInjectionPointsWithoutInitializingApplicationClasses() throws Exception {
        var variables = rules(Injection.class);
        assertEquals(4, variables.size());
        assertTrue(variables.get("WORKER_TOKEN").get("secret").asBoolean());
        assertEquals(1, variables.get("WORKER_THREADS").get("minimum").intValue());
        assertTrue(variables.has("IO_ENVARIN_QUARKUS_SCHEMAGENERATORTEST_INJECTION_INHERITED"));
        assertFalse(variables.get("WORKER_OVERRIDE").get("required").asBoolean());
    }

    @ConfigMapping interface Container {
        @NotNull Optional<String> container();
        Optional<@NotNull String> contents();
    }

    @Test
    void distinguishesOptionalContainerFromConstrainedContents() throws Exception {
        var variables = rules(Container.class);
        assertFalse(variables.get("CONTAINER").get("required").booleanValue());
        assertTrue(variables.get("CONTENTS").get("required").booleanValue());
    }

    @ConfigMapping interface Unsafe { @EnvarinSecret @WithDefault("fixtureOnly") String credential(); }
    static class UnsafeField { @EnvarinSecret @ConfigProperty(name = "fixture.key", defaultValue = "fixtureOnly") String value; }
    @EnvarinSecret static class UnsafeGroup { @ConfigProperty(name = "group.value", defaultValue = "fixtureOnly") String value; }
    @ConfigMapping interface Expression { @WithDefault("${fixture.value}") String value(); }
    @ConfigMapping interface Dynamic { Map<String, String> labels(); }
    @ConfigMapping interface Regex { @Pattern(regexp = "unpublished") String constrained(); }
    @ConfigMapping interface Impossible { @Min(51) @Max(50) int pool(); }
    @ConfigMapping interface Invalid { @Max(50) @WithDefault("51") int pool(); }
    @ConfigMapping interface Conditional { Optional<Database> nested(); }
    @ConfigMapping interface Cycle { Cycle inner(); }
    @ConfigMapping interface Collision { String oneTwo(); @WithName("one.two") String other(); }
    static class Convert implements Converter<String> { public String convert(String value) { throw new AssertionError(); } }
    @ConfigMapping interface Unknown { @WithConverter(Convert.class) String name(); }

    @Test
    void rejectsHazardsWithoutDisclosingInput() {
        review("secret-default", Unsafe.class);
        review("secret-default", UnsafeField.class);
        review("secret-default", UnsafeGroup.class);
        review("unsafe-default", Expression.class);
        review("unsupported-type-or-collection", Dynamic.class);
        review("unsupported-validation", Regex.class);
        review("empty-intersection", Impossible.class);
        review("invalid-default", Invalid.class);
        review("conditional-group", Conditional.class, Database.class);
        review("recursive-or-invalid-group", Cycle.class);
        review("conflicting-declarations", Collision.class);
        review("custom-converter", Unknown.class);
    }
}
