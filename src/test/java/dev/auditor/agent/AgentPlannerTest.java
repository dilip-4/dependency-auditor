package dev.auditor.agent;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.CheckStatus;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.auditor.version.Gap;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Agent wiring without calling the LLM. */
class AgentPlannerTest {

    private static AuditReport report() {
        Vulnerability v = new Vulnerability("GHSA-jfh8-c2jp-5v3q", List.of("CVE-2021-44228"), "RCE", Severity.CRITICAL,
                10.0, List.of(new Vulnerability.AffectedRange("ECOSYSTEM", List.of(
                new Vulnerability.Event("introduced", "2.13.0"), new Vulnerability.Event("fixed", "2.15.0")))),
                List.of(), true);
        DependencyAudit log4j = new DependencyAudit(
                new Dependency("org.apache.logging.log4j", "log4j-core", "2.14.1", "2.14.1", "compile", false, null),
                CheckStatus.OK, null, List.of(v), CheckStatus.OK, null, "2.24.3", Gap.MINOR, "2.15.0", Gap.MINOR, null);
        DependencyAudit guava = new DependencyAudit(
                new Dependency("com.google.guava", "guava", "30.1-jre", "30.1-jre", "compile", false, null),
                CheckStatus.OK, null, List.of(), CheckStatus.OK, null, "33.3.1-jre", Gap.MAJOR, null, null, null);
        DependencyAudit offline = new DependencyAudit(
                new Dependency("org.x", "x", "1.0", "1.0", "compile", false, null),
                CheckStatus.NOT_CHECKED, "OSV.dev unreachable", List.of(), CheckStatus.OK, null, "1.0", Gap.UP_TO_DATE,
                null, null, null);
        return new AuditReport(Path.of("pom.xml"), Instant.EPOCH, List.of(log4j, guava, offline));
    }

    @Test
    void withoutApiKeyUsesRulesAndMakesNoLlmCalls() {
        ActionPlan plan = new AgentPlanner(null, "gemini-3.5-flash-lite").plan(report(), null);
        assertThat(plan.source()).isEqualTo("rule-based fallback");
        assertThat(plan.llmRequests()).isZero();
        assertThat(plan.warnings()).singleElement().asString().contains("GEMINI_API_KEY");
        assertThat(plan.markdown())
                .contains("### Fix now\n- **org.apache.logging.log4j:log4j-core** `2.14.1` → `2.15.0`")
                .contains("CVE-2021-44228 (critical)")
                .contains("### Plan soon\n- **com.google.guava:guava** `30.1-jre` → `33.3.1-jre`")
                .contains("### Can wait\n_Nothing here._")
                .doesNotContain("org.x:x");
    }

    @Test
    void withoutModelNameUsesRules() {
        ActionPlan plan = new AgentPlanner("key", " ").plan(report(), null);
        assertThat(plan.warnings()).singleElement().asString().contains("GEMINI_MODEL");
    }

    @Test
    void flagsVersionsTheModelInvented() {
        String md = """
                ### Fix now
                - **log4j-core** `2.14.1` → `2.15.0`. Fixes CVE-2021-44228.
                - **guava** `30.1-jre` → `34.0.0-jre`.
                """;
        assertThat(AgentPlanner.checkVersions(md, report()))
                .singleElement().asString().contains("34.0.0-jre");
    }

    @Test
    void toolPayloadIsHonestAboutUncheckedDependencies() {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> deps = (List<Map<String, Object>>) AuditorTools.auditPayload(report()).get("dependencies");
        Map<String, Object> offline = deps.get(2);
        assertThat(offline.get("status")).isEqualTo("not checked");
        assertThat(offline.get("vulnerabilityCheck")).isEqualTo("NOT CHECKED: OSV.dev unreachable");
        assertThat(offline).doesNotContainKey("vulnerabilities");
        assertThat(deps.get(0).get("minimumSafeVersion")).isEqualTo("2.15.0");
    }
}
