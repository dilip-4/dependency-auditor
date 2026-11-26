package dev.auditor.central;

import dev.auditor.http.LookupException;
import dev.auditor.testutil.FakeHttpFetcher;
import dev.auditor.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MavenCentralClientTest {

    private final FakeHttpFetcher http = new FakeHttpFetcher();
    private final MavenCentralClient client = new MavenCentralClient(http);

    @Test
    void buildsMetadataUrlFromCoordinates() {
        assertThat(client.metadataUrl("org.apache.logging.log4j", "log4j-core"))
                .isEqualTo("https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml");
    }

    @Test
    void readsAllVersions() throws Exception {
        http.get(client.metadataUrl("org.apache.logging.log4j", "log4j-core"), Fixtures.read("central/log4j-core-metadata.xml"));
        assertThat(client.allVersions("org.apache.logging.log4j", "log4j-core"))
                .startsWith("2.0-beta9", "2.0")
                .endsWith("2.24.3", "3.0.0-beta2")
                .hasSize(12);
    }

    @Test
    void notFoundIsReportedAsLookupFailure() {
        assertThatThrownBy(() -> client.allVersions("com.private", "internal-lib"))
                .isInstanceOf(LookupException.class)
                .hasMessageContaining("not found on Maven Central");
    }

    @Test
    void networkFailureIsReportedAsLookupFailure() {
        http.unreachablePrefixes.add("https://repo1.maven.org/");
        assertThatThrownBy(() -> client.allVersions("org.apache.logging.log4j", "log4j-core"))
                .isInstanceOf(LookupException.class)
                .hasMessageContaining("unreachable");
    }
}
