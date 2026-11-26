package dev.auditor;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Decides whether the run should fail (for CI): any vulnerability at or above the threshold
 * in a non-test dependency. Unknown severities and "not checked" dependencies do not fail the run
 * (a flaky network should not break builds); they are reported as warnings instead.
 */
public record FailPolicy(Severity threshold) {

    /** Parses "critical", "high", "medium" or "low". Empty for anything else. */
    public static Optional<FailPolicy> parse(String value) {
        if (value == null) {
            return Optional.empty();
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> Optional.of(new FailPolicy(Severity.CRITICAL));
            case "high" -> Optional.of(new FailPolicy(Severity.HIGH));
            case "medium" -> Optional.of(new FailPolicy(Severity.MEDIUM));
            case "low" -> Optional.of(new FailPolicy(Severity.LOW));
            default -> Optional.empty();
        };
    }

    /** One line per offending vulnerability, e.g. "log4j-core 2.14.1: CVE-2021-44228 (critical)". */
    public List<String> violations(AuditReport report) {
        List<String> found = new ArrayList<>();
        for (DependencyAudit a : report.dependencies()) {
            if (a.dependency().isTestScope()) {
                continue;
            }
            for (Vulnerability v : a.vulnerabilities()) {
                if (v.severity() != Severity.UNKNOWN && v.severity().ordinal() <= threshold.ordinal()) {
                    found.add(a.dependency().coordinates() + " " + a.dependency().version() + ": "
                            + v.displayId() + " (" + v.severity().label() + ")");
                }
            }
        }
        return found;
    }
}
