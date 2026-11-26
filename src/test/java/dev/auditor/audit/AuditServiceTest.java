package dev.auditor.audit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.auditor.agent.RuleBasedPlanner;
import dev.auditor.central.MavenCentralClient;
import dev.auditor.http.CachingHttpFetcher;
import dev.auditor.http.HttpResult;
import dev.auditor.osv.OsvClient;
import dev.auditor.osv.Severity;
import dev.auditor.pom.PomParser;
import dev.auditor.report.MarkdownReportWriter;
import dev.auditor.testutil.FakeHttpFetcher;
import dev.auditor.testutil.Fixtures;
import dev.auditor.version.Gap;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

/** Full deterministic pipeline against a fake network: no real HTTP, no LLM. */
class AuditServiceTest {

    private static final String LOG4J = "org.apache.logging.log4j:log4j-core";

    @TempDir
    Path dir;

    private FakeHttpFetcher network;
    private CachingHttpFetcher http;
    private AuditService service;
    private Path pom;

    @BeforeEach
    void setUp() throws Exception {
        network = new FakeHttpFetcher();
        http = new CachingHttpFetcher(network);
        service = new AuditService(new PomParser(), new OsvClient(http), new MavenCentralClient(http),
                Clock.fixed(Instant.parse("2026-11-26T10:00:00Z"), ZoneOffset.UTC));

        ObjectMapper json = new ObjectMapper();
        network.postHandler = body -> {
            try {
                StringBuilder results = new StringBuilder("{\"results\":[");
                JsonNode queries = json.readTree(body).path("queries");
                for (int i = 0; i < queries.size(); i++) {
                    if (i > 0) {
                        results.append(',');
                    }
                    boolean log4j = queries.get(i).path("package").path("name").asText().equals(LOG4J);
                    results.append(log4j
                            ? "{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"},{\"id\":\"CVE-2021-44228\"},"
                              + "{\"id\":\"GHSA-7rjr-3q55-vv33\"},{\"id\":\"GHSA-8489-44mv-ggj8\"}]}"
                            : "{}");
                }
                return new HttpResult(200, results.append("]}").toString());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        };
        for (String id : new String[]{"GHSA-jfh8-c2jp-5v3q", "GHSA-7rjr-3q55-vv33", "GHSA-8489-44mv-ggj8"}) {
            network.get("https://api.osv.dev/v1/vulns/" + id, Fixtures.read("osv/" + id + ".json"));
        }
        network.get("https://api.osv.dev/v1/vulns/CVE-2021-44228", """
                {"id":"CVE-2021-44228","aliases":["GHSA-jfh8-c2jp-5v3q"],"affected":[]}""");
        network.get("https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml",
                Fixtures.read("central/log4j-core-metadata.xml"));
        network.get("https://repo1.maven.org/maven2/org/safe/safe-lib/maven-metadata.xml", """
                <metadata><versioning><versions><version>1.0.0</version><version>1.0.1</version>
                </versions></versioning></metadata>""");

        pom = dir.resolve("pom.xml");
        Files.writeString(pom, """
                <project>
                  <groupId>demo</groupId><artifactId>demo</artifactId><version>1</version>
                  <properties><log4j.version>2.14.1</log4j.version></properties>
                  <dependencies>
                    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
                      <version>${log4j.version}</version></dependency>
                    <dependency><groupId>org.safe</groupId><artifactId>safe-lib</artifactId><version>1.0.0</version></dependency>
                    <dependency><groupId>com.private</groupId><artifactId>internal</artifactId><version>3.0</version></dependency>
                    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId></dependency>
                  </dependencies>
                </project>""");
    }

    private DependencyAudit find(AuditReport report, String artifactId) {
        return report.dependencies().stream()
                .filter(a -> a.dependency().artifactId().equals(artifactId)).findFirst().orElseThrow();
    }

    @Test
    void auditsVulnerableDependencyEndToEnd() throws Exception {
        AuditReport report = service.audit(pom);
        DependencyAudit log4j = find(report, "log4j-core");

        assertThat(log4j.status()).isEqualTo(DependencyAudit.Status.VULNERABLE);
        assertThat(log4j.vulnerabilities()).extracting(v -> v.displayId())
                .containsExactlyInAnyOrder("CVE-2021-44228", "CVE-2021-45046", "CVE-2021-44832"); // alias deduped
        assertThat(log4j.highestSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(log4j.latestVersion()).isEqualTo("2.24.3");                // 3.0.0-beta2 ignored
        assertThat(log4j.gap()).isEqualTo(Gap.MINOR);
        assertThat(log4j.minimumSafeVersion()).isEqualTo("2.17.1");
        assertThat(log4j.minimumSafeGap()).isEqualTo(Gap.MINOR);
    }

    @Test
    void outdatedAndUnresolvedAndNotFound() throws Exception {
        AuditReport report = service.audit(pom);

        DependencyAudit safe = find(report, "safe-lib");
        assertThat(safe.status()).isEqualTo(DependencyAudit.Status.OUTDATED);
        assertThat(safe.gap()).isEqualTo(Gap.PATCH);

        DependencyAudit internal = find(report, "internal");
        assertThat(internal.versionCheck()).isEqualTo(CheckStatus.NOT_CHECKED);
        assertThat(internal.vulnerabilityCheck()).isEqualTo(CheckStatus.OK);
        assertThat(internal.status()).isEqualTo(DependencyAudit.Status.NOT_CHECKED);

        assertThat(find(report, "spring-boot-starter").status()).isEqualTo(DependencyAudit.Status.UNRESOLVED);
        assertThat(report.unresolved()).hasSize(1);
    }

    @Test
    void osvOutageMeansNotCheckedNeverClean() throws Exception {
        network.unreachablePrefixes.add("https://api.osv.dev/");
        AuditReport report = service.audit(pom);

        for (DependencyAudit a : report.dependencies()) {
            if (a.dependency().isResolved()) {
                assertThat(a.vulnerabilityCheck()).isEqualTo(CheckStatus.NOT_CHECKED);
                assertThat(a.status()).isNotEqualTo(DependencyAudit.Status.UP_TO_DATE);
            }
        }
        // safe-lib is outdated per Central, but its vulnerability status is unknown: it must not look clean.
        assertThat(find(report, "safe-lib").status()).isEqualTo(DependencyAudit.Status.NOT_CHECKED);

        String md = new MarkdownReportWriter().render(report, RuleBasedPlanner.plan(report, "test"));
        assertThat(md).contains("**not checked**").contains("NOT a clean result").contains("OSV.dev unreachable");
        assertThat(md).doesNotContain("none known");
    }

    @Test
    void failedAdvisoryDetailsStillCountAsVulnerable() throws Exception {
        network.gets.remove("https://api.osv.dev/v1/vulns/GHSA-7rjr-3q55-vv33");
        network.unreachablePrefixes.add("https://api.osv.dev/v1/vulns/GHSA-7rjr");
        DependencyAudit log4j = find(service.audit(pom), "log4j-core");

        assertThat(log4j.isVulnerable()).isTrue();
        assertThat(log4j.vulnerabilityCheckNote()).contains("GHSA-7rjr-3q55-vv33");
        assertThat(log4j.minimumSafeVersion()).isNull();
        assertThat(log4j.minimumSafeNote()).contains("cannot calculate");
    }

    @Test
    void cachesHttpResponsesWithinARun() throws Exception {
        service.audit(pom);
        int first = http.networkCalls();
        service.audit(pom);
        assertThat(http.networkCalls()).isEqualTo(first);
        // Central returned 404 for com.private: cached too, not refetched.
        assertThat(network.calls.stream().filter(c -> c.contains("com/private")).count()).isEqualTo(1);
    }

    @Test
    void reportSummaryCountsComeFromData() throws Exception {
        AuditReport report = service.audit(pom);
        assertThat(MarkdownReportWriter.summaryLine(report))
                .startsWith("2 critical, 0 high, 1 medium, 0 low vulnerabilities in 1 dependencies")
                .contains("2 outdated (0 major, 1 minor, 1 patch)")
                .contains("1 unresolved");
    }
}
