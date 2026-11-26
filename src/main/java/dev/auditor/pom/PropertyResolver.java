package dev.auditor.pom;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves ${property} references using only properties defined in the same pom
 * (plus project.* built-ins). Never guesses: anything it can't resolve comes back with a reason.
 */
public final class PropertyResolver {

    private static final Pattern REF = Pattern.compile("\\$\\{([^}]+)}");

    private final Map<String, String> properties;

    public PropertyResolver(Map<String, String> properties) {
        this.properties = Map.copyOf(properties);
    }

    public Resolution resolve(String raw) {
        if (raw == null) {
            return Resolution.unresolved("missing value");
        }
        return resolve(raw, new ArrayDeque<>());
    }

    private Resolution resolve(String raw, Deque<String> stack) {
        Matcher m = REF.matcher(raw);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String name = m.group(1).trim();
            if (stack.contains(name)) {
                List<String> chain = new ArrayList<>(stack);
                Collections.reverse(chain);
                chain.add(name);
                return Resolution.unresolved("circular property reference: " + String.join(" -> ", chain));
            }
            String value = properties.get(name);
            if (value == null) {
                if (name.startsWith("env.")) {
                    return Resolution.unresolved("${" + name + "} comes from an environment variable");
                }
                return Resolution.unresolved("property ${" + name
                        + "} is not defined in this pom (may come from a parent POM or the command line)");
            }
            stack.push(name);
            Resolution inner = resolve(value, stack);
            stack.pop();
            if (!inner.isResolved()) {
                return inner;
            }
            m.appendReplacement(out, Matcher.quoteReplacement(inner.value()));
        }
        m.appendTail(out);
        String result = out.toString().trim();
        return result.isEmpty() ? Resolution.unresolved("empty value") : Resolution.of(result);
    }
}
