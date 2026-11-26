package dev.auditor.audit;

import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.auditor.version.Gap;

import java.util.List;

/** Everything the deterministic checks found about one dependency. */
public record DependencyAudit(
        Dependency dependency,
        CheckStatus vulnerabilityCheck,
        String vulnerabilityCheckNote,
        List<Vulnerability> vulnerabilities,
        CheckStatus versionCheck,
        String versionCheckNote,
        String latestVersion,
        Gap gap,
        String minimumSafeVersion,
        Gap minimumSafeGap,
        String minimumSafeNote) {

    public enum Status {
        VULNERABLE("vulnerable"),
        OUTDATED("outdated"),
        UP_TO_DATE("up to date"),
        UNRESOLVED("unresolved"),
        NOT_CHECKED("not checked");

        private final String label;

        Status(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public Status status() {
        if (!dependency.isResolved()) {
            return Status.UNRESOLVED;
        }
        if (!vulnerabilities.isEmpty()) {
            return Status.VULNERABLE;
        }
        // Never call something clean unless the vulnerability check actually ran.
        if (vulnerabilityCheck != CheckStatus.OK) {
            return Status.NOT_CHECKED;
        }
        if (isOutdated()) {
            return Status.OUTDATED;
        }
        if (versionCheck != CheckStatus.OK) {
            return Status.NOT_CHECKED;
        }
        return Status.UP_TO_DATE;
    }

    public boolean isVulnerable() {
        return !vulnerabilities.isEmpty();
    }

    public boolean isOutdated() {
        return versionCheck == CheckStatus.OK && gap != Gap.UP_TO_DATE && gap != null;
    }

    public Severity highestSeverity() {
        Severity worst = Severity.UNKNOWN;
        for (Vulnerability v : vulnerabilities) {
            if (v.severity().isMoreSevereThan(worst)) {
                worst = v.severity();
            }
        }
        return worst;
    }

    /** The version we'd suggest: the minimum safe one if vulnerable, otherwise the latest. */
    public String recommendedVersion() {
        if (isVulnerable()) {
            return minimumSafeVersion;
        }
        return isOutdated() ? latestVersion : null;
    }

    public Gap recommendedGap() {
        return isVulnerable() ? minimumSafeGap : gap;
    }
}
