package dev.auditor.agent;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.version.Gap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;

/** Deterministic action list used when the LLM is not configured or fails. No grouping or nuance. */
public final class RuleBasedPlanner {

    private RuleBasedPlanner() {
    }

    public static ActionPlan plan(AuditReport report, String reason) {
        List<DependencyAudit> fixNow = new ArrayList<>();
        List<DependencyAudit> planSoon = new ArrayList<>();
        List<DependencyAudit> canWait = new ArrayList<>();

        for (DependencyAudit a : report.dependencies()) {
            if (a.isVulnerable()) {
                Severity s = a.highestSeverity();
                boolean serious = s == Severity.CRITICAL || s == Severity.HIGH;
                (serious && !a.dependency().isTestScope() ? fixNow : planSoon).add(a);
            } else if (a.isOutdated()) {
                (a.gap() == Gap.MAJOR ? planSoon : canWait).add(a);
            }
        }
        Comparator<DependencyAudit> bySeverity = Comparator.comparing(DependencyAudit::highestSeverity);
        fixNow.sort(bySeverity);
        planSoon.sort(bySeverity);

        StringBuilder md = new StringBuilder();
        section(md, "Fix now", fixNow);
        section(md, "Plan soon", planSoon);
        section(md, "Can wait", canWait);
        return new ActionPlan(md.toString().strip(), "rule-based fallback", List.of(reason), 0);
    }

    private static void section(StringBuilder md, String title, List<DependencyAudit> items) {
        md.append("### ").append(title).append("\n");
        if (items.isEmpty()) {
            md.append("_Nothing here._\n\n");
            return;
        }
        for (DependencyAudit a : items) {
            md.append("- ").append(item(a)).append("\n");
        }
        md.append("\n");
    }

    static String item(DependencyAudit a) {
        StringBuilder s = new StringBuilder();
        s.append("**").append(a.dependency().coordinates()).append("** `").append(a.dependency().version()).append("`");
        String target = a.recommendedVersion();
        if (target != null) {
            s.append(" → `").append(target).append("`.");
        } else if (a.isVulnerable()) {
            s.append(": no safe version known (").append(a.minimumSafeNote()).append(").");
        }
        if (a.isVulnerable()) {
            s.append(" Fixes: ").append(a.vulnerabilities().stream()
                    .map(v -> v.displayId() + " (" + v.severity().label() + ")")
                    .collect(Collectors.joining(", "))).append(".");
        } else {
            s.append(" ").append(capitalize(a.gap().label())).append(" update.");
        }
        Gap g = a.recommendedGap();
        if (target != null && g != null) {
            s.append(" Risk: ").append(g.risk()).append(".");
        }
        if (a.dependency().isTestScope()) {
            s.append(" (test scope)");
        }
        return s.toString();
    }

    private static String capitalize(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    static String ids(List<Vulnerability> vulns) {
        return vulns.stream().map(Vulnerability::displayId).collect(Collectors.joining(", "));
    }
}
