package dev.auditor.version;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class VersionsTest {

    @ParameterizedTest
    @ValueSource(strings = {"2.0-beta9", "3.0.0-alpha1", "6.0.0-RC1", "1.0-rc", "3.0.0-M5", "1.0-milestone-2",
            "2.1.0-SNAPSHOT", "5.0.0.CR1", "1.0.0-preview", "22-ea", "1.2.0.Beta3", "4.0.0-b02"})
    void detectsPreReleases(String v) {
        assertThat(Versions.isPreRelease(v)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"2.17.1", "33.0.0-jre", "33.0.0-android", "5.3.30.RELEASE", "6.4.4.Final",
            "1.0-GA", "2.9.10.1", "20231013", "Hoxton.SR12"})
    void stableVersionsAreNotPreReleases(String v) {
        assertThat(Versions.isPreRelease(v)).isFalse();
    }

    @ParameterizedTest
    @CsvSource({
            "2.14.1, 2.14.1, UP_TO_DATE",
            "2.14.1, 2.14.0, UP_TO_DATE",
            "2.14.1, 2.14.2, PATCH",
            "2.9.8, 2.9.10.1, PATCH",
            "2.14.1, 2.17.1, MINOR",
            "3.2.1, 4.4, MAJOR",
            "30.1-jre, 33.0.0-jre, MAJOR",
            "1.0, 1.0.1, PATCH",
            "Hoxton.SR12, Ilford.SR1, UNKNOWN"
    })
    void classifiesGap(String current, String target, Gap expected) {
        assertThat(Versions.gap(current, target)).isEqualTo(expected);
    }

    @Test
    void usesMavenOrdering() {
        assertThat(Versions.compare("2.9.10.1", "2.9.10")).isPositive();
        assertThat(Versions.compare("2.10.0", "2.9.10")).isPositive();
        assertThat(Versions.compare("1.0-beta1", "1.0")).isNegative();
        assertThat(Versions.compare("1.0.0", "1.0")).isZero();
    }

    @Test
    void stableReleasesAreFilteredAndSorted() {
        List<String> all = List.of("2.15.0", "2.0-beta9", "2.10.0", "2.9.0", "3.0.0-RC1", "2.11.0-SNAPSHOT");
        assertThat(Versions.stableReleases(all, "2.9.0")).containsExactly("2.9.0", "2.10.0", "2.15.0");
    }

    @Test
    void staysOnTheSameFlavor() {
        List<String> all = List.of("30.1-jre", "30.1-android", "33.7.2-android", "33.8.0-jre", "33.9.0-android");
        assertThat(Versions.stableReleases(all, "30.1-jre")).containsExactly("30.1-jre", "33.8.0-jre");
        assertThat(Versions.stableReleases(all, "30.1-android")).containsExactly("30.1-android", "33.7.2-android", "33.9.0-android");
        // No flavor on the current version, or a plain release marker: no filtering.
        assertThat(Versions.stableReleases(List.of("19.0", "33.8.0-jre"), "19.0")).hasSize(2);
        assertThat(Versions.flavor("1.0-GA")).isNull();
        assertThat(Versions.flavor("2.14.1")).isNull();
    }

    @Test
    void ignoresDateStyleVersionsUnlessCurrentIsDateStyle() {
        // commons-io really has a version "20030203.000550" that Maven would rank above 2.x.
        List<String> all = List.of("1.4", "2.11.0", "2.15.1", "20030203.000550");
        assertThat(Versions.stableReleases(all, "2.11.0")).containsExactly("1.4", "2.11.0", "2.15.1");
        assertThat(Versions.stableReleases(List.of("20230227", "20231013"), "20230227"))
                .containsExactly("20230227", "20231013");
    }
}
