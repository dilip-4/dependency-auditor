package dev.auditor.audit;

import dev.auditor.osv.AffectedRangeMatcher;
import dev.auditor.osv.Vulnerability;
import dev.auditor.version.Versions;

import java.util.ArrayList;
import java.util.List;

/**
 * Finds the smallest version above the current one that is affected by none of the known vulnerabilities.
 *
 * <p>Taking the highest "fixed" event is not enough: a version can be fixed for one advisory and still
 * be hit by another (or by a later regression), so each candidate is tested against every advisory.
 */
public final class MinimumFixCalculator {

    /** @param version null when no safe version could be determined; {@code note} explains why */
    public record MinimumFix(String version, String note) {
        public boolean found() {
            return version != null;
        }
    }

    /**
     * @param stableReleasesAscending releases from Maven Central, or null if Central couldn't be reached
     *                                (then the candidates are the "fixed" versions from OSV)
     */
    public MinimumFix calculate(String current, List<Vulnerability> vulns, List<String> stableReleasesAscending) {
        if (vulns.isEmpty()) {
            return new MinimumFix(null, "no known vulnerabilities");
        }
        for (Vulnerability v : vulns) {
            if (!v.hasRangeData()) {
                return new MinimumFix(null, "cannot calculate: no affected-range data for " + v.displayId());
            }
        }

        boolean fromReleases = stableReleasesAscending != null;
        List<String> candidates = new ArrayList<>();
        if (fromReleases) {
            candidates.addAll(stableReleasesAscending);
        } else {
            for (Vulnerability v : vulns) {
                for (String f : v.fixedVersions()) {
                    if (!candidates.contains(f) && !Versions.isPreRelease(f)) {
                        candidates.add(f);
                    }
                }
            }
            candidates.sort(Versions.ORDER);
        }

        for (String candidate : candidates) {
            if (Versions.compare(candidate, current) <= 0) {
                continue;
            }
            boolean safe = vulns.stream().noneMatch(v -> AffectedRangeMatcher.isAffected(candidate, v));
            if (safe) {
                return new MinimumFix(candidate, fromReleases
                        ? null
                        : "based on OSV fix data only (Maven Central not reachable to confirm the release exists)");
            }
        }
        return new MinimumFix(null, "no released version fixes all known vulnerabilities");
    }
}
