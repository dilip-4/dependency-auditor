package dev.auditor.pom;

/** Result of resolving a ${...} expression: either a value or a reason it could not be resolved. */
public record Resolution(String value, String reason) {

    public static Resolution of(String value) {
        return new Resolution(value, null);
    }

    public static Resolution unresolved(String reason) {
        return new Resolution(null, reason);
    }

    public boolean isResolved() {
        return value != null;
    }
}
