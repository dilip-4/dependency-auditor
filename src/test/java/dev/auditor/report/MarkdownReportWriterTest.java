package dev.auditor.report;

import dev.auditor.agent.ActionPlan;
import dev.auditor.audit.AuditReport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MarkdownReportWriterTest {

    @TempDir
    Path dir;

    private final ActionPlan plan = new ActionPlan("### Fix now\n_Nothing here._", "rule-based fallback", List.of(), 0);

    @Test
    void refusesToOverwriteThePom() throws Exception {
        Path pom = dir.resolve("pom.xml");
        Files.writeString(pom, "<project/>");
        AuditReport report = new AuditReport(pom, Instant.EPOCH, List.of());

        assertThatThrownBy(() -> new MarkdownReportWriter().write(report, plan, pom)).isInstanceOf(IOException.class);
        assertThatThrownBy(() -> new MarkdownReportWriter().write(report, plan, dir.resolve("other.xml")))
                .isInstanceOf(IOException.class);
        assertThat(Files.readString(pom)).isEqualTo("<project/>");
    }

    @Test
    void writesReportWithAllSections() throws Exception {
        AuditReport report = new AuditReport(dir.resolve("pom.xml"), Instant.EPOCH, List.of());
        Path out = dir.resolve("audit-report.md");
        new MarkdownReportWriter().write(report, plan, out);
        assertThat(Files.readString(out))
                .contains("**Summary:** 0 critical")
                .contains("## Prioritized actions")
                .contains("## All dependencies")
                .contains("## Unresolved and not-checked dependencies");
    }
}
