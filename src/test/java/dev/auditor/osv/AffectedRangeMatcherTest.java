package dev.auditor.osv;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AffectedRangeMatcherTest {

    static Vulnerability vuln(List<String> versions, Vulnerability.AffectedRange... ranges) {
        return new Vulnerability("TEST-1", List.of(), "test", Severity.HIGH, null, List.of(ranges), versions, true);
    }

    static Vulnerability.AffectedRange range(String... typeVersionPairs) {
        List<Vulnerability.Event> events = new java.util.ArrayList<>();
        for (int i = 0; i < typeVersionPairs.length; i += 2) {
            events.add(new Vulnerability.Event(typeVersionPairs[i], typeVersionPairs[i + 1]));
        }
        return new Vulnerability.AffectedRange("ECOSYSTEM", events);
    }

    @Test
    void introducedZeroToFixed() {
        Vulnerability v = vuln(List.of(), range("introduced", "0", "fixed", "2.9.10"));
        assertThat(AffectedRangeMatcher.isAffected("1.0", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("2.9.8", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("2.9.10", v)).isFalse();
        assertThat(AffectedRangeMatcher.isAffected("2.10.0", v)).isFalse();
    }

    @Test
    void multipleRangesForBackportedFixes() {
        Vulnerability v = vuln(List.of(),
                range("introduced", "2.13.0", "fixed", "2.15.0"),
                range("introduced", "2.0-beta9", "fixed", "2.12.2"));
        assertThat(AffectedRangeMatcher.isAffected("2.0-beta8", v)).isFalse();
        assertThat(AffectedRangeMatcher.isAffected("2.12.1", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("2.12.2", v)).isFalse();   // backport fix
        assertThat(AffectedRangeMatcher.isAffected("2.13.0", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("2.14.1", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("2.15.0", v)).isFalse();
    }

    @Test
    void lastAffectedIsInclusive() {
        Vulnerability v = vuln(List.of(), range("introduced", "1.0", "last_affected", "1.5"));
        assertThat(AffectedRangeMatcher.isAffected("1.5", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("1.5.1", v)).isFalse();
    }

    @Test
    void eventsAreSortedBeforeEvaluation() {
        Vulnerability v = vuln(List.of(), range("fixed", "3.0", "introduced", "2.0"));
        assertThat(AffectedRangeMatcher.isAffected("2.5", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("3.0", v)).isFalse();
    }

    @Test
    void explicitVersionListCounts() {
        Vulnerability v = vuln(List.of("3.2.1"));
        assertThat(AffectedRangeMatcher.isAffected("3.2.1", v)).isTrue();
        assertThat(AffectedRangeMatcher.isAffected("3.2.2", v)).isFalse();
    }
}
