package dev.auditor.pom;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PropertyResolverTest {

    private final PropertyResolver resolver = new PropertyResolver(Map.of(
            "a", "1",
            "b", "${a}.2",
            "c", "${b}.${a}",
            "self", "${self}",
            "x", "${y}",
            "y", "${x}"));

    @Test
    void literalPassesThrough() {
        assertThat(resolver.resolve("3.2.1").value()).isEqualTo("3.2.1");
    }

    @Test
    void resolvesMultipleAndNestedReferences() {
        assertThat(resolver.resolve("${c}").value()).isEqualTo("1.2.1");
        assertThat(resolver.resolve("v${a}-${b}").value()).isEqualTo("v1-1.2");
    }

    @Test
    void reportsUndefinedProperty() {
        Resolution r = resolver.resolve("${nope}");
        assertThat(r.isResolved()).isFalse();
        assertThat(r.reason()).contains("${nope}");
    }

    @Test
    void reportsEnvironmentVariables() {
        assertThat(resolver.resolve("${env.VERSION}").reason()).contains("environment variable");
    }

    @Test
    void detectsCycles() {
        assertThat(resolver.resolve("${self}").reason()).contains("circular");
        assertThat(resolver.resolve("${x}").reason()).contains("x -> y -> x");
    }
}
