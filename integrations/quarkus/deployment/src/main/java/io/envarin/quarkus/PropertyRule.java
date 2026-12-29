package io.envarin.quarkus;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.jboss.jandex.AnnotationInstance;
import org.jboss.jandex.ClassInfo;
import org.jboss.jandex.FieldInfo;

import static io.envarin.quarkus.SchemaGenerator.require;
import static io.envarin.quarkus.SchemaGenerator.review;

/** A single scalar declaration. Intersect each Bean Validation constraint with the Java type. */
final class PropertyRule {
    private final String kind;
    private final boolean optional;
    private final boolean secret;
    private List<String> choices;
    private long min = Long.MIN_VALUE;
    private long max = Long.MAX_VALUE;
    private int shortest;
    private int longest = Integer.MAX_VALUE;
    private boolean nonBlank;
    private boolean mandatory;

    PropertyRule(String type, ClassInfo info, boolean optional, boolean secret) {
        this.optional = optional;
        this.secret = secret;
        this.kind = switch (type) {
            case "java.lang.String" -> "string";
            case "boolean", "java.lang.Boolean" -> "boolean";
            case "byte", "java.lang.Byte" -> integer(Byte.MIN_VALUE, Byte.MAX_VALUE);
            case "short", "java.lang.Short" -> integer(Short.MIN_VALUE, Short.MAX_VALUE);
            case "int", "java.lang.Integer", "java.util.OptionalInt" -> integer(Integer.MIN_VALUE, Integer.MAX_VALUE);
            case "long", "java.lang.Long", "java.util.OptionalLong" -> "integer";
            default -> {
                require(info != null && info.isEnum(), "unsupported-type-or-collection");
                choices = info.enumConstants().stream().map(FieldInfo::name).sorted().toList();
                require(!choices.isEmpty(), "empty-enum");
                yield "enum";
            }
        };
    }

    private String integer(long low, long high) {
        min = low;
        max = high;
        return "integer";
    }

    void constrain(AnnotationInstance annotation) {
        String name = annotation.name().toString();
        if (!name.startsWith("jakarta.validation.constraints.")) return;
        require(annotation.value("groups") == null || annotation.value("groups").asClassArray().length == 0,
                "validation-groups");
        switch (name.substring(name.lastIndexOf('.') + 1)) {
            case "NotNull" -> mandatory = true;
            case "NotBlank", "NotEmpty" -> {
                require(kind.equals("string"), "string-constraint");
                mandatory = true;
                shortest = Math.max(1, shortest);
                nonBlank |= name.endsWith(".NotBlank");
            }
            case "Size" -> {
                require(kind.equals("string"), "size-constraint");
                if (annotation.value("min") != null) shortest = Math.max(shortest, annotation.value("min").asInt());
                if (annotation.value("max") != null) longest = Math.min(longest, annotation.value("max").asInt());
            }
            case "Min" -> lower(annotation.value().asLong());
            case "Max" -> upper(annotation.value().asLong());
            case "Positive" -> lower(1);
            case "PositiveOrZero" -> lower(0);
            case "Negative" -> upper(-1);
            case "NegativeOrZero" -> upper(0);
            default -> throw review("unsupported-validation");
        }
    }

    private void lower(long value) {
        require(kind.equals("integer"), "numeric-constraint");
        min = Math.max(value, min);
    }

    private void upper(long value) {
        require(kind.equals("integer"), "numeric-constraint");
        max = Math.min(value, max);
    }

    Map<String, Object> finish(String fallback) {
        require(min <= max && shortest >= 0 && shortest <= longest, "empty-intersection");
        var result = new LinkedHashMap<String, Object>();
        result.put("type", kind);
        boolean required = mandatory || (!optional && fallback == null);
        result.put("required", required);
        // Quarkus treats an empty string as a cleared property.
        if (required && kind.equals("string")) {
            shortest = Math.max(1, shortest);
            require(shortest <= longest, "empty-intersection");
        }
        if (secret) result.put("secret", true);
        if (choices != null) result.put("values", choices);
        // Keep negative bounds and large longs exact across JSON readers.
        if (min != Long.MIN_VALUE) result.put("minimum", bound(min));
        if (max != Long.MAX_VALUE) result.put("maximum", bound(max));
        if (shortest > 0 || longest < Integer.MAX_VALUE) result.put("lengthUnit", "utf16");
        if (shortest > 0) result.put("minLength", shortest);
        if (longest < Integer.MAX_VALUE) result.put("maxLength", longest);
        if (nonBlank) result.put("nonBlank", true);
        if (fallback != null) {
            require(!secret && !fallback.isEmpty() && !fallback.contains("${") && fallback.indexOf(0) == -1,
                    "unsafe-default");
            require(valid(fallback), "invalid-default");
            result.put("default", fallback);
        }
        return result;
    }

    private static Object bound(long value) {
        return value < 0 || value > 9007199254740991L ? Long.toString(value) : value;
    }

    private boolean valid(String value) {
        return switch (kind) {
            case "boolean" -> value.equals("true") || value.equals("false");
            case "enum" -> choices.contains(value);
            case "integer" -> {
                if (!value.matches("[+-]?[0-9]+")) yield false;
                try {
                    long n = Long.parseLong(value);
                    yield min <= n && n <= max;
                } catch (NumberFormatException ignored) {
                    yield false;
                }
            }
            default -> value.length() >= shortest
                    && value.length() <= longest && (!nonBlank || !value.isBlank());
        };
    }
}
