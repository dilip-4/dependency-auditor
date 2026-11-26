package dev.auditor.audit;

import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.version.Gap;

import java.nio.file.Path;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Result of auditing one pom. All counts here are computed in Java, never by the LLM. */
public record AuditReport(Path pom, Instant generatedAt, List<DependencyAudit> dependencies) {

    /** Number of advisories per severity, counted per dependency they affect. */
    public Map<Severity, Integer> vulnerabilityCounts() {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        for (DependencyAudit d : dependencies) {
            for (Vulnerability v : d.vulnerabilities()) {
                counts.merge(v.severity(), 1, Integer::sum);
            }
        }
        return counts;
    }

    public long vulnerableCount() {
        return dependencies.stream().filter(DependencyAudit::isVulnerable).count();
    }

    public long outdatedCount() {
        return dependencies.stream().filter(DependencyAudit::isOutdated).count();
    }

    public long outdatedCount(Gap gap) {
        return dependencies.stream().filter(d -> d.isOutdated() && d.gap() == gap).count();
    }

    public List<DependencyAudit> unresolved() {
        return dependencies.stream().filter(d -> !d.dependency().isResolved()).toList();
    }

    /** Resolved dependencies where at least one check could not run. */
    public List<DependencyAudit> notChecked() {
        return dependencies.stream()
                .filter(d -> d.dependency().isResolved())
                .filter(d -> d.vulnerabilityCheck() == CheckStatus.NOT_CHECKED
                        || d.versionCheck() == CheckStatus.NOT_CHECKED)
                .toList();
    }
}
