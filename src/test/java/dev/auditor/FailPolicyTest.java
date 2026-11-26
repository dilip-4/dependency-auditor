package dev.auditor;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.CheckStatus;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.auditor.version.Gap;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class FailPolicyTest {

    private static DependencyAudit dep(String artifactId, String scope, Severity... severities) {
        List<Vulnerability> vulns = new java.util.ArrayList<>();
        for (int i = 0; i < severities.length; i++) {
            vulns.add(new Vulnerability("GHSA-" + artifactId + "-" + i, List.of(), "x", severities[i], null,
                    List.of(), List.of(), true));
        }
        return new DependencyAudit(new Dependency("g", artifactId, "1.0", "1.0", scope, false, null),
                CheckStatus.OK, null, vulns, CheckStatus.OK, null, "1.0", Gap.UP_TO_DATE, null, null, null);
    }

    private static final AuditReport REPORT = new AuditReport(Path.of("pom.xml"), Instant.EPOCH, List.of(
            dep("app-lib", "compile", Severity.HIGH, Severity.MEDIUM),
            dep("runtime-lib", "runtime", Severity.CRITICAL),
            dep("test-lib", "test", Severity.CRITICAL),
            dep("odd-lib", "compile", Severity.UNKNOWN)));

    @Test
    void criticalThresholdIgnoresTestScopeAndUnknown() {
        assertThat(FailPolicy.parse("critical").orElseThrow().violations(REPORT))
                .containsExactly("g:runtime-lib 1.0: GHSA-runtime-lib-0 (critical)");
    }

    @Test
    void lowerThresholdIncludesMoreSevereLevels() {
        assertThat(FailPolicy.parse("HIGH").orElseThrow().violations(REPORT)).hasSize(2);
        assertThat(FailPolicy.parse("medium").orElseThrow().violations(REPORT)).hasSize(3);
    }

    @Test
    void rejectsUnknownLevels() {
        assertThat(FailPolicy.parse("severe")).isEmpty();
        assertThat(FailPolicy.parse(null)).isEmpty();
    }

    @Test
    void parsesArgumentsInAnyOrder() {
        Main.Args a = Main.parseArgs(new String[]{"backend/pom.xml", "--fail-on=critical"});
        assertThat(a.error()).isNull();
        assertThat(a.pom()).isEqualTo(Path.of("backend/pom.xml"));
        assertThat(a.failPolicy().threshold()).isEqualTo(Severity.CRITICAL);

        assertThat(Main.parseArgs(new String[]{"pom.xml"}).failPolicy()).isNull();
    }

    @Test
    void reportsArgumentErrors() {
        assertThat(Main.parseArgs(new String[]{}).error()).contains("No pom.xml");
        assertThat(Main.parseArgs(new String[]{"--fail-on=nope", "pom.xml"}).error()).contains("Unknown --fail-on level");
        assertThat(Main.parseArgs(new String[]{"--verbose", "pom.xml"}).error()).contains("Unknown option");
        assertThat(Main.parseArgs(new String[]{"a.xml", "b.xml"}).error()).contains("Only one");
    }

    @Test
    void badArgumentsExitWithErrorCodeBeforeAnyNetworkCall() {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int code = Main.run(new String[]{"--fail-on=nope", "pom.xml"}, new PrintStream(buf, true, StandardCharsets.UTF_8));
        assertThat(code).isEqualTo(Main.EXIT_ERROR);
        assertThat(buf.toString(StandardCharsets.UTF_8)).contains("Usage:");
    }
}
