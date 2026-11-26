package dev.auditor.pom;

/**
 * A dependency declared in the pom.
 *
 * @param groupId          resolved groupId (or the raw text if it could not be resolved)
 * @param artifactId       resolved artifactId
 * @param declaredVersion  the version text as written in the pom (may contain ${...}), or null if absent
 * @param version          the concrete version, or null if it could not be resolved
 * @param scope            compile / runtime / test / provided / system / import
 * @param managedOnly      true if it only appears in &lt;dependencyManagement&gt;
 * @param unresolvedReason why {@code version} is null; null when resolved
 */
public record Dependency(
        String groupId,
        String artifactId,
        String declaredVersion,
        String version,
        String scope,
        boolean managedOnly,
        String unresolvedReason) {

    public String coordinates() {
        return groupId + ":" + artifactId;
    }

    public boolean isResolved() {
        return version != null;
    }

    public boolean isTestScope() {
        return "test".equals(scope);
    }
}
