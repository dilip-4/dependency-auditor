package dev.auditor.osv;

import dev.auditor.version.Versions;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Decides whether a version is affected by an advisory, following the OSV schema's
 * range evaluation: events are sorted by version; "introduced" opens a range,
 * "fixed" closes it (exclusive), "last_affected" closes it (inclusive).
 */
public final class AffectedRangeMatcher {

    private AffectedRangeMatcher() {
    }

    public static boolean isAffected(String version, Vulnerability vuln) {
        if (vuln.affectedVersions().contains(version)) {
            return true;
        }
        for (Vulnerability.AffectedRange range : vuln.ranges()) {
            if (isAffected(version, range)) {
                return true;
            }
        }
        return false;
    }

    static boolean isAffected(String version, Vulnerability.AffectedRange range) {
        List<Vulnerability.Event> events = new ArrayList<>(range.events());
        events.removeIf(e -> "limit".equals(e.type()));
        events.sort(Comparator.comparing(Vulnerability.Event::version, AffectedRangeMatcher::compareEventVersions));

        boolean affected = false;
        for (Vulnerability.Event e : events) {
            switch (e.type()) {
                case "introduced" -> {
                    if ("0".equals(e.version()) || Versions.compare(version, e.version()) >= 0) {
                        affected = true;
                    }
                }
                case "fixed" -> {
                    if (Versions.compare(version, e.version()) >= 0) {
                        affected = false;
                    }
                }
                case "last_affected" -> {
                    if (Versions.compare(version, e.version()) > 0) {
                        affected = false;
                    }
                }
                default -> { }
            }
        }
        return affected;
    }

    /** "0" means "the beginning of time" in OSV and must sort first. */
    private static int compareEventVersions(String a, String b) {
        if ("0".equals(a)) {
            return "0".equals(b) ? 0 : -1;
        }
        if ("0".equals(b)) {
            return 1;
        }
        return Versions.compare(a, b);
    }
}
