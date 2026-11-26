package dev.auditor.audit;

import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class MinimumFixCalculatorTest {

    private final MinimumFixCalculator calc = new MinimumFixCalculator();

    private static final List<String> RELEASES = List.of(
            "2.0", "2.12.1", "2.12.2", "2.12.4", "2.13.0", "2.14.1", "2.15.0", "2.16.0", "2.17.0", "2.17.1", "2.24.3");

    private static Vulnerability vuln(String id, String... introFixedPairs) {
        List<Vulnerability.AffectedRange> ranges = new ArrayList<>();
        for (int i = 0; i < introFixedPairs.length; i += 2) {
            ranges.add(new Vulnerability.AffectedRange("ECOSYSTEM", List.of(
                    new Vulnerability.Event("introduced", introFixedPairs[i]),
                    new Vulnerability.Event("fixed", introFixedPairs[i + 1]))));
        }
        return new Vulnerability(id, List.of(), id, Severity.HIGH, null, ranges, List.of(), true);
    }

    @Test
    void smallestReleaseThatFixesAllVulnerabilities() {
        List<Vulnerability> vulns = List.of(
                vuln("A", "2.13.0", "2.15.0"),
                vuln("B", "2.13.0", "2.16.0"),
                vuln("C", "2.13.0", "2.17.1"));
        MinimumFixCalculator.MinimumFix fix = calc.calculate("2.14.1", vulns, RELEASES);
        assertThat(fix.version()).isEqualTo("2.17.1");
        assertThat(fix.note()).isNull();
    }

    @Test
    void doesNotPickAVersionFixedForOneButAffectedByAnother() {
        // A is fixed in 2.15.0, but D was introduced in 2.15.0 and fixed in 2.17.0.
        List<Vulnerability> vulns = List.of(vuln("A", "2.13.0", "2.15.0"), vuln("D", "2.15.0", "2.17.0"));
        assertThat(calc.calculate("2.14.1", vulns, RELEASES).version()).isEqualTo("2.17.0");
    }

    @Test
    void prefersBackportOnTheCurrentLineWhenItIsSmaller() {
        Vulnerability v = vuln("A", "2.13.0", "2.15.0", "2.0", "2.12.2");
        assertThat(calc.calculate("2.12.1", List.of(v), RELEASES).version()).isEqualTo("2.12.2");
    }

    @Test
    void neverSuggestsADowngrade() {
        Vulnerability v = vuln("A", "2.13.0", "2.15.0", "2.0", "2.12.2");
        assertThat(calc.calculate("2.14.1", List.of(v), RELEASES).version()).isEqualTo("2.15.0");
    }

    @Test
    void reportsWhenNoReleaseFixesEverything() {
        Vulnerability v = vuln("A", "0", "9.0.0");
        MinimumFixCalculator.MinimumFix fix = calc.calculate("2.14.1", List.of(v), RELEASES);
        assertThat(fix.found()).isFalse();
        assertThat(fix.note()).contains("no released version");
    }

    @Test
    void usesOsvFixedVersionsWhenCentralIsUnavailable() {
        List<Vulnerability> vulns = List.of(vuln("A", "2.13.0", "2.15.0"), vuln("B", "2.13.0", "2.16.0"));
        MinimumFixCalculator.MinimumFix fix = calc.calculate("2.14.1", vulns, null);
        assertThat(fix.version()).isEqualTo("2.16.0");
        assertThat(fix.note()).contains("OSV fix data only");
    }

    @Test
    void refusesToGuessWithoutRangeData() {
        MinimumFixCalculator.MinimumFix fix = calc.calculate("2.14.1",
                List.of(vuln("A", "2.13.0", "2.15.0"), Vulnerability.idOnly("GHSA-x")), RELEASES);
        assertThat(fix.found()).isFalse();
        assertThat(fix.note()).contains("cannot calculate").contains("GHSA-x");
    }
}
