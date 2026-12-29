package io.envarin.quarkus;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithConverter;
import io.smallrye.config.WithDefault;
import io.smallrye.config.WithName;
import io.smallrye.config.WithParentName;
import io.smallrye.config.common.utils.StringUtil;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.jandex.AnnotationInstance;
import org.jboss.jandex.AnnotationTarget;
import org.jboss.jandex.ClassInfo;
import org.jboss.jandex.DotName;
import org.jboss.jandex.IndexView;
import org.jboss.jandex.Type;

/** Reads application bytecode metadata only. Never resolve a property or load a user class. */
final class SchemaGenerator {
    private static final DotName CONVERTER = DotName.createSimple(WithConverter.class.getName());
    private final IndexView index;
    private final Map<String, Map<String, Object>> variables = new TreeMap<>();
    private final Map<String, String> properties = new TreeMap<>();
    private final Set<DotName> visiting = new HashSet<>();

    SchemaGenerator(IndexView index) {
        this.index = index;
    }

    byte[] generate(String application) throws IOException {
        require(!application.isBlank() && application.length() <= 128, "application-id");
        for (var mapping : index.getAnnotations(ConfigMapping.class)) {
            require(mapping.target().kind() == AnnotationTarget.Kind.CLASS, "mapping-prefix-override");
            var root = mapping.target().asClass();
            group(root, text(mapping, "prefix", ""), naming(mapping), false);
        }
        for (var property : index.getAnnotations(ConfigProperty.class)) {
            injection(property);
        }
        require(!variables.isEmpty(), "no-static-properties");
        var schema = new LinkedHashMap<String, Object>();
        schema.put("schemaVersion", 1);
        schema.put("application", application);
        schema.put("variables", variables);
        byte[] bytes = new ObjectMapper().writerWithDefaultPrettyPrinter().writeValueAsBytes(schema);
        require(bytes.length <= 32768, "schema-size");
        return bytes;
    }

    private static Function<String, String> naming(AnnotationInstance mapping) {
        var strategy = mapping.value("namingStrategy");
        var getters = mapping.value("beanStyleGetters");
        var bean = getters != null && getters.asBoolean()
                ? ConfigMapping.BeanStyleGetters.ENABLED : ConfigMapping.BeanStyleGetters.DISABLED;
        return bean.andThen(strategy == null ? ConfigMapping.NamingStrategy.KEBAB_CASE
                : ConfigMapping.NamingStrategy.valueOf(strategy.asEnum()));
    }

    private void group(ClassInfo group, String prefix, Function<String, String> naming, boolean inheritedSecret) {
        require(group.isInterface() && visiting.add(group.name()) && visiting.size() <= 32, "recursive-or-invalid-group");
        boolean secret = inheritedSecret || group.hasDeclaredAnnotation(EnvarinSecret.class);
        for (var parent : group.interfaceNames()) {
            var info = index.getClassByName(parent);
            require(info != null, "external-parent");
            group(info, prefix, naming, secret);
        }
        for (var method : group.methods()) {
            if (method.isSynthetic() || !Modifier.isAbstract(method.flags())) continue;
            require(method.parametersCount() == 0, "mapping-parameters");
            var named = method.declaredAnnotation(WithName.class);
            boolean parent = method.hasDeclaredAnnotation(WithParentName.class);
            require(!parent || named == null, "conflicting-name");
            String segment = named == null ? naming.apply(method.name()) : named.value().asString();
            String path = parent ? prefix : prefix.isEmpty() ? segment : prefix + "." + segment;
            var fallback = method.declaredAnnotation(WithDefault.class);
            property(path, method, method.returnType(), fallback == null ? null : fallback.value().asString(),
                    naming, secret);
        }
        visiting.remove(group.name());
    }

    private void injection(AnnotationInstance property) {
        var target = property.target();
        String path = text(property, "name", "");
        Type type;
        boolean secret;
        if (target.kind() == AnnotationTarget.Kind.FIELD) {
            var field = target.asField();
            type = field.type();
            secret = field.declaringClass().hasDeclaredAnnotation(EnvarinSecret.class);
            if (path.isBlank()) {
                path = field.declaringClass().name().toString().replace('$', '.') + "." + field.name();
            }
        } else {
            require(target.kind() == AnnotationTarget.Kind.METHOD_PARAMETER && !path.isBlank(), "unnamed-injection");
            type = target.asMethodParameter().type();
            var method = target.asMethodParameter().method();
            secret = method.declaringClass().hasDeclaredAnnotation(EnvarinSecret.class)
                    || method.hasDeclaredAnnotation(EnvarinSecret.class);
        }
        String fallback = text(property, "defaultValue", null);
        if (ConfigProperty.UNCONFIGURED_VALUE.equals(fallback)) fallback = null;
        property(path, target, type, fallback, null, secret);
    }

    private void property(String path, AnnotationTarget target, Type raw, String fallback,
            Function<String, String> naming, boolean inheritedSecret) {
        boolean secret = inheritedSecret || target.hasDeclaredAnnotation(EnvarinSecret.class);
        require(!secret || fallback == null, "secret-default");
        require(!target.hasDeclaredAnnotation(WithConverter.class) && !raw.hasAnnotation(CONVERTER),
                "custom-converter");
        var annotations = new ArrayList<>(target.declaredAnnotations());
        annotations.addAll(raw.annotations());
        String type = raw.name().toString();
        boolean optional = type.equals("java.util.Optional") || type.equals("java.util.OptionalInt")
                || type.equals("java.util.OptionalLong");
        // @NotNull Optional<T> constrains the container. Optional<@NotNull T>
        // constrains its contents. Only the latter requires a supplied value.
        if (optional) {
            annotations.removeIf(a -> a.name().toString().equals("jakarta.validation.constraints.NotNull"));
        }
        if (type.equals("java.util.Optional")) {
            require(raw.kind() == Type.Kind.PARAMETERIZED_TYPE, "raw-optional");
            raw = raw.asParameterizedType().arguments().getFirst();
            require(!raw.hasAnnotation(CONVERTER), "custom-converter");
            annotations.addAll(raw.annotations());
            type = raw.name().toString();
        }
        for (var annotation : annotations) {
            var name = annotation.name().toString();
            if (name.startsWith("jakarta.validation.constraints.")) continue;
            var definition = index.getClassByName(annotation.name());
            require(!name.startsWith("org.hibernate.validator.constraints.")
                    && (definition == null || !definition.hasDeclaredAnnotation("jakarta.validation.Constraint")),
                    "unsupported-validation");
        }
        var info = index.getClassByName(raw.name());
        if (info != null && info.isInterface() && naming != null) {
            require(!optional && fallback == null, "conditional-group");
            var mapping = info.declaredAnnotation(ConfigMapping.class);
            require(annotations.stream().noneMatch(a -> a.name().toString().startsWith("jakarta.validation.constraints.")
                    && !a.name().toString().equals("jakarta.validation.constraints.NotNull")), "group-constraint");
            group(info, path, mapping == null ? naming : naming(mapping), secret);
            return;
        }
        require(path.matches("[a-zA-Z_][a-zA-Z0-9_.-]*") && !path.contains("..") && !path.endsWith("."),
                "dynamic-or-ambiguous-name");
        var key = StringUtil.replaceNonAlphanumericByUnderscores(path).toUpperCase(Locale.ROOT);
        require(key.length() <= 128, "name-length");
        require(raw.kind() != Type.Kind.ARRAY, "collection");
        var rule = new PropertyRule(type, info, optional, secret);
        for (var annotation : annotations) rule.constrain(annotation);
        var value = rule.finish(fallback);
        var prior = properties.putIfAbsent(key, path);
        require(prior == null || prior.equals(path) && variables.get(key).equals(value), "conflicting-declarations");
        variables.put(key, value);
        require(variables.size() <= 256, "rule-count");
    }

    static String text(AnnotationInstance annotation, String key, String fallback) {
        var value = annotation.value(key);
        return value == null ? fallback : value.asString();
    }

    static void require(boolean valid, String reason) {
        if (!valid) throw review(reason);
    }

    static IllegalArgumentException review(String reason) {
        // Build logs may be public. Never embed a property, class, method, literal or caught exception.
        return new IllegalArgumentException("Envarin schema requires review (" + reason + ")");
    }
}
