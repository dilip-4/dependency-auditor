package dev.auditor.version;

import org.apache.maven.artifact.versioning.ComparableVersion;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Version comparison and classification, using Maven's own ComparableVersion ordering. */
public final class Versions {

    /** Maven's ordering. */
    public static final Comparator<String> ORDER = Versions::compare;

    private static final Pattern TOKEN_SPLIT =
            Pattern.compile("[.\\-_+~]|(?<=\\d)(?=[a-zA-Z])|(?<=[a-zA-Z])(?=\\d)");

    private static final Set<String> PRE_RELEASE_TOKENS = Set.of(
            "alpha", "a", "beta", "b", "rc", "cr", "m", "milestone", "snapshot",
            "preview", "pre", "ea", "dev", "nightly", "incubating");

    /** First numeric segment at or above this looks like a date (e.g. 20040616), not a semantic version. */
    private static final long DATE_LIKE_MAJOR = 1000;

    private Versions() {
    }

    public static int compare(String a, String b) {
        return new ComparableVersion(a).compareTo(new ComparableVersion(b));
    }

    /** True for alpha, beta, RC, CR, milestone (M1), SNAPSHOT, preview, EA, dev builds. */
    public static boolean isPreRelease(String version) {
        for (String token : TOKEN_SPLIT.split(version.toLowerCase(Locale.ROOT))) {
            if (PRE_RELEASE_TOKENS.contains(token)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Stable releases sorted ascending. Drops pre-releases, and drops date-style versions
     * (e.g. commons-io's 20030203.000550) unless the current version is itself date-style,
     * because Maven would otherwise rank them as "newest".
     */
    public static List<String> stableReleases(List<String> all, String currentVersion) {
        boolean currentDateLike = majorOf(currentVersion) >= DATE_LIKE_MAJOR;
        String currentFlavor = flavor(currentVersion);
        List<String> result = new ArrayList<>();
        for (String v : all) {
            if (isPreRelease(v)) {
                continue;
            }
            if (!currentDateLike && majorOf(v) >= DATE_LIKE_MAJOR) {
                continue;
            }
            if (currentFlavor != null && !currentFlavor.equals(flavor(v))) {
                continue;
            }
            result.add(v);
        }
        result.sort(ORDER);
        return result;
    }

    /** Classifies how far {@code current} is behind {@code target}. */
    public static Gap gap(String current, String target) {
        if (current == null || target == null) {
            return Gap.UNKNOWN;
        }
        if (compare(target, current) <= 0) {
            return Gap.UP_TO_DATE;
        }
        long[] c = numericParts(current);
        long[] t = numericParts(target);
        if (c == null || t == null) {
            return Gap.UNKNOWN;
        }
        if (t[0] != c[0]) {
            return Gap.MAJOR;
        }
        if (t[1] != c[1]) {
            return Gap.MINOR;
        }
        return Gap.PATCH;
    }

    /** Leading numeric components [major, minor, patch]; missing ones are 0; null if not numeric at all. */
    static long[] numericParts(String version) {
        String[] parts = version.split("[.\\-]");
        long[] out = new long[3];
        int found = 0;
        for (String p : parts) {
            if (found == 3 || !p.matches("\\d{1,18}")) {
                break;
            }
            out[found++] = Long.parseLong(p);
        }
        return found == 0 ? null : out;
    }

    private static final Set<String> RELEASE_QUALIFIERS = Set.of("ga", "final", "release");

    /**
     * A build flavor published in parallel lines, like Guava's "-jre" and "-android": the trailing
     * "-letters" qualifier, if it is not a pre-release or a plain release marker. Upgrades stay on the
     * same flavor. Returns null when the version has no flavor.
     */
    static String flavor(String version) {
        if (version == null) {
            return null;
        }
        int dash = version.lastIndexOf('-');
        if (dash < 0) {
            return null;
        }
        String suffix = version.substring(dash + 1).toLowerCase(Locale.ROOT);
        if (!suffix.matches("[a-z]+") || PRE_RELEASE_TOKENS.contains(suffix) || RELEASE_QUALIFIERS.contains(suffix)) {
            return null;
        }
        return suffix;
    }

    private static long majorOf(String version) {
        long[] parts = version == null ? null : numericParts(version);
        return parts == null ? -1 : parts[0];
    }
}
