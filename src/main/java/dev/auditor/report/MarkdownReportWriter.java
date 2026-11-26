package dev.auditor.report;

import dev.auditor.agent.ActionPlan;
import dev.auditor.audit.AuditReport;
import dev.auditor.audit.CheckStatus;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.version.Gap;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Renders the Markdown report. Every section except the action list is generated from data in Java. */
public final class MarkdownReportWriter {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    /** Writes the report. Refuses to write over the audited pom (the auditor is read-only). */
    public void write(AuditReport report, ActionPlan plan, Path output) throws IOException {
        Path out = output.toAbsolutePath().normalize();
        if (out.equals(report.pom().toAbsolutePath().normalize()) || !out.getFileName().toString().endsWith(".md")) {
            throw new IOException("Refusing to write the report to " + out + ": it must be a separate .md file");
        }
        Files.writeString(out, render(report, plan), StandardCharsets.UTF_8);
    }

    public String render(AuditReport report, ActionPlan plan) {
        StringBuilder md = new StringBuilder();
        md.append("# Dependency audit report\n\n");
        md.append("- **POM:** `").append(report.pom().toAbsolutePath().normalize()).append("`\n");
        md.append("- **Generated:** ").append(TIME.format(report.generatedAt())).append("\n");
        md.append("- **Action list written by:** ").append(plan.source()).append("\n\n");

        md.append("**Summary:** ").append(summaryLine(report)).append("\n\n");

        md.append("## Prioritized actions\n\n");
        for (String w : plan.warnings()) {
            md.append("> ⚠️ ").append(w).append("\n");
        }
        if (!plan.warnings().isEmpty()) {
            md.append("\n");
        }
        md.append(plan.markdown().strip()).append("\n\n");

        renderTable(md, report);
        renderVulnerabilityDetails(md, report);
        renderUnresolvedAndNotChecked(md, report);

        md.append("## About this report\n\n");
        md.append("- Only **direct** dependencies declared in this pom are audited; transitive dependencies are not checked yet.\n");
        md.append("- Versions inherited from a parent POM or an imported BOM are not looked up; they are listed as unresolved.\n");
        md.append("- Vulnerability data: [OSV.dev](https://osv.dev). Release data: Maven Central. ");
        md.append("\"Minimum safe version\" is the lowest stable release that none of the known advisories affect.\n");
        md.append("- Counts, tables and versions are computed by the tool; the action list wording is ")
                .append(plan.source().startsWith("rule") ? "rule-based." : "written by an AI model from that data.")
                .append("\n");
        return md.toString();
    }

    public static String summaryLine(AuditReport report) {
        Map<Severity, Integer> c = report.vulnerabilityCounts();
        StringBuilder s = new StringBuilder();
        s.append(c.get(Severity.CRITICAL)).append(" critical, ")
                .append(c.get(Severity.HIGH)).append(" high, ")
                .append(c.get(Severity.MEDIUM)).append(" medium, ")
                .append(c.get(Severity.LOW)).append(" low");
        if (c.get(Severity.UNKNOWN) > 0) {
            s.append(", ").append(c.get(Severity.UNKNOWN)).append(" unknown-severity");
        }
        s.append(" vulnerabilities in ").append(report.vulnerableCount()).append(" dependencies");
        s.append(" · ").append(report.outdatedCount()).append(" outdated (")
                .append(report.outdatedCount(Gap.MAJOR)).append(" major, ")
                .append(report.outdatedCount(Gap.MINOR)).append(" minor, ")
                .append(report.outdatedCount(Gap.PATCH)).append(" patch)");
        s.append(" · ").append(report.unresolved().size()).append(" unresolved");
        s.append(" · ").append(report.notChecked().size()).append(" not fully checked");
        s.append(" · ").append(report.dependencies().size()).append(" dependencies total");
        return s.toString();
    }

    private static void renderTable(StringBuilder md, AuditReport report) {
        md.append("## All dependencies\n\n");
        md.append("| Dependency | Scope | Current | Latest stable | Gap | Vulnerabilities | Min. safe version | Status |\n");
        md.append("|---|---|---|---|---|---|---|---|\n");
        for (DependencyAudit a : report.dependencies()) {
            var d = a.dependency();
            md.append("| `").append(d.coordinates()).append("` | ")
                    .append(d.scope()).append(d.managedOnly() ? " (managed)" : "").append(" | ")
                    .append(d.isResolved() ? "`" + d.version() + "`" : "—").append(" | ")
                    .append(a.latestVersion() != null ? "`" + a.latestVersion() + "`" : dash(a.versionCheck())).append(" | ")
                    .append(a.latestVersion() != null ? a.gap().label() : "—").append(" | ")
                    .append(vulnCell(a)).append(" | ")
                    .append(a.minimumSafeVersion() != null ? "`" + a.minimumSafeVersion() + "`"
                            : a.isVulnerable() ? "none known" : "—").append(" | ")
                    .append(statusCell(a)).append(" |\n");
        }
        md.append("\n");
    }

    private static String vulnCell(DependencyAudit a) {
        if (a.vulnerabilityCheck() == CheckStatus.NOT_CHECKED) {
            return "**not checked**";
        }
        if (a.vulnerabilityCheck() == CheckStatus.SKIPPED) {
            return "—";
        }
        if (a.vulnerabilities().isEmpty()) {
            return "none known";
        }
        return a.vulnerabilities().stream()
                .map(v -> v.displayId() + " (" + v.severity().label() + ")")
                .collect(Collectors.joining("<br>"));
    }

    private static String statusCell(DependencyAudit a) {
        return switch (a.status()) {
            case VULNERABLE -> "🔴 vulnerable";
            case OUTDATED -> "🟡 outdated";
            case UP_TO_DATE -> "🟢 up to date";
            case UNRESOLVED -> "⚪ unresolved";
            case NOT_CHECKED -> "⚪ not checked";
        };
    }

    private static String dash(CheckStatus status) {
        return status == CheckStatus.NOT_CHECKED ? "**not checked**" : "—";
    }

    private static void renderVulnerabilityDetails(StringBuilder md, AuditReport report) {
        List<DependencyAudit> vulnerable = report.dependencies().stream().filter(DependencyAudit::isVulnerable).toList();
        if (vulnerable.isEmpty()) {
            return;
        }
        md.append("## Vulnerability details\n\n");
        for (DependencyAudit a : vulnerable) {
            md.append("### `").append(a.dependency().coordinates()).append(":").append(a.dependency().version()).append("`\n\n");
            for (Vulnerability v : a.vulnerabilities()) {
                md.append("- **").append(v.displayId()).append("** (").append(v.severity().label());
                if (v.cvssScore() != null) {
                    md.append(", CVSS ").append(v.cvssScore());
                }
                md.append(")");
                List<String> others = v.allIds().stream().filter(i -> !i.equals(v.displayId())).toList();
                if (!others.isEmpty()) {
                    md.append(" also known as ").append(String.join(", ", others));
                }
                md.append(": ").append(escape(v.summary()));
                if (!v.fixedVersions().isEmpty()) {
                    md.append(" Fixed in: ").append(String.join(", ", v.fixedVersions())).append(".");
                }
                md.append(" [osv.dev](https://osv.dev/vulnerability/").append(v.id()).append(")\n");
            }
            if (a.minimumSafeNote() != null) {
                md.append("\n_Minimum safe version: ").append(a.minimumSafeNote()).append("._\n");
            }
            if (a.vulnerabilityCheckNote() != null) {
                md.append("\n_Note: ").append(a.vulnerabilityCheckNote()).append("._\n");
            }
            md.append("\n");
        }
    }

    private static void renderUnresolvedAndNotChecked(StringBuilder md, AuditReport report) {
        md.append("## Unresolved and not-checked dependencies\n\n");
        List<DependencyAudit> unresolved = report.unresolved();
        List<DependencyAudit> notChecked = report.notChecked();
        if (unresolved.isEmpty() && notChecked.isEmpty()) {
            md.append("_Every dependency was resolved and fully checked._\n\n");
            return;
        }
        if (!unresolved.isEmpty()) {
            md.append("### Unresolved versions (not audited)\n\n");
            for (DependencyAudit a : unresolved) {
                var d = a.dependency();
                md.append("- `").append(d.coordinates()).append("`");
                if (d.declaredVersion() != null) {
                    md.append(" (declared as `").append(d.declaredVersion()).append("`)");
                }
                md.append(": ").append(d.unresolvedReason()).append("\n");
            }
            md.append("\n");
        }
        if (!notChecked.isEmpty()) {
            md.append("### Not checked (a data source could not be reached; this is NOT a clean result)\n\n");
            for (DependencyAudit a : notChecked) {
                md.append("- `").append(a.dependency().coordinates()).append(":").append(a.dependency().version()).append("`");
                if (a.vulnerabilityCheck() == CheckStatus.NOT_CHECKED) {
                    md.append(". Vulnerabilities not checked: ").append(a.vulnerabilityCheckNote());
                }
                if (a.versionCheck() == CheckStatus.NOT_CHECKED) {
                    md.append(". Latest version not checked: ").append(a.versionCheckNote());
                }
                md.append("\n");
            }
            md.append("\n");
        }
    }

    private static String escape(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\n", " ");
    }
}
