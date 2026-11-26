package dev.auditor.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.auditor.http.HttpResult;
import dev.auditor.http.LookupException;
import dev.auditor.testutil.FakeHttpFetcher;
import dev.auditor.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OsvClientTest {

    private static final String LOG4J = "org.apache.logging.log4j:log4j-core";
    private final FakeHttpFetcher http = new FakeHttpFetcher();
    private final OsvClient client = new OsvClient(http);
    private final ObjectMapper json = new ObjectMapper();

    @Test
    void batchQueryReturnsIdsInInputOrder() throws Exception {
        http.postHandler = body -> {
            JsonNode q = read(body).path("queries");
            assertThat(q.get(0).path("package").path("ecosystem").asText()).isEqualTo("Maven");
            assertThat(q.get(0).path("package").path("name").asText()).isEqualTo(LOG4J);
            assertThat(q.get(0).path("version").asText()).isEqualTo("2.14.1");
            return new HttpResult(200, """
                    {"results":[{"vulns":[{"id":"GHSA-1"},{"id":"GHSA-2"}]},{}]}""");
        };
        List<List<String>> ids = client.queryBatch(List.of(
                new OsvClient.PackageQuery(LOG4J, "2.14.1"),
                new OsvClient.PackageQuery("org.safe:safe", "1.0")));
        assertThat(ids).containsExactly(List.of("GHSA-1", "GHSA-2"), List.of());
    }

    @Test
    void followsPageTokens() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        http.postHandler = body -> {
            if (calls.incrementAndGet() == 1) {
                return new HttpResult(200, """
                        {"results":[{"vulns":[{"id":"A"}],"next_page_token":"t1"},{"vulns":[{"id":"C"}]}]}""");
            }
            JsonNode q = read(body).path("queries");
            assertThat(q.size()).isEqualTo(1);
            assertThat(q.get(0).path("page_token").asText()).isEqualTo("t1");
            return new HttpResult(200, """
                    {"results":[{"vulns":[{"id":"B"}]}]}""");
        };
        List<List<String>> ids = client.queryBatch(List.of(
                new OsvClient.PackageQuery("g:a", "1"), new OsvClient.PackageQuery("g:c", "1")));
        assertThat(ids).containsExactly(List.of("A", "B"), List.of("C"));
    }

    @Test
    void networkFailureIsAnErrorNotAnEmptyResult() {
        http.unreachablePrefixes.add("https://api.osv.dev/");
        assertThatThrownBy(() -> client.queryBatch(List.of(new OsvClient.PackageQuery(LOG4J, "2.14.1"))))
                .isInstanceOf(LookupException.class)
                .hasMessageContaining("unreachable");
    }

    @Test
    void serverErrorIsAnError() {
        http.postHandler = body -> new HttpResult(503, "");
        assertThatThrownBy(() -> client.queryBatch(List.of(new OsvClient.PackageQuery(LOG4J, "2.14.1"))))
                .isInstanceOf(LookupException.class)
                .hasMessageContaining("503");
    }

    @Test
    void parsesDetailsAndNarrowsToPackage() throws Exception {
        http.get("https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q", Fixtures.read("osv/GHSA-jfh8-c2jp-5v3q.json"));
        Vulnerability v = client.getVulnerability("GHSA-jfh8-c2jp-5v3q", LOG4J);

        assertThat(v.displayId()).isEqualTo("CVE-2021-44228");
        assertThat(v.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(v.cvssScore()).isEqualTo(10.0);
        assertThat(v.ranges()).hasSize(2);                     // GIT range and other package dropped
        assertThat(v.fixedVersions()).containsExactly("2.15.0", "2.12.2");
    }

    @Test
    void fallsBackToCvssAndDetailsWhenLabelAndSummaryMissing() throws Exception {
        http.get("https://api.osv.dev/v1/vulns/GHSA-8489-44mv-ggj8", Fixtures.read("osv/GHSA-8489-44mv-ggj8.json"));
        Vulnerability v = client.getVulnerability("GHSA-8489-44mv-ggj8", LOG4J);
        assertThat(v.cvssScore()).isEqualTo(6.6);
        assertThat(v.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(v.summary()).startsWith("Remote code execution via JDBC Appender").doesNotContain("More text");
    }

    private JsonNode read(String body) {
        try {
            return json.readTree(body);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
