package dev.auditor.audit;

import dev.auditor.central.MavenCentralClient;
import dev.auditor.http.LookupException;
import dev.auditor.osv.OsvClient;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.auditor.pom.PomParseException;
import dev.auditor.pom.PomParser;
import dev.auditor.version.Gap;
import dev.auditor.version.Versions;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Runs all deterministic checks for a pom in one batch: one OSV batch query, parallel OSV detail
 * and Maven Central lookups, then version classification and minimum-fix calculation.
 */
public final class AuditService {

    private static final int PARALLELISM = 8;

    private final PomParser parser;
    private final OsvClient osv;
    private final MavenCentralClient central;
    private final MinimumFixCalculator fixCalculator = new MinimumFixCalculator();
    private final Clock clock;

    /** Stable releases per groupId:artifactId from the last audit (served to the agent's second tool). */
    private final Map<String, List<String>> releasesByPackage = new ConcurrentHashMap<>();

    public AuditService(PomParser parser, OsvClient osv, MavenCentralClient central, Clock clock) {
        this.parser = parser;
        this.osv = osv;
        this.central = central;
        this.clock = clock;
    }

    public AuditReport audit(Path pom) throws PomParseException {
        List<Dependency> deps = parser.parse(pom);
        List<Dependency> resolved = deps.stream().filter(Dependency::isResolved).toList();

        // 1. One batch call to OSV for every resolved dependency.
        List<List<String>> idsPerDep = null;
        String osvFailure = null;
        if (!resolved.isEmpty()) {
            try {
                idsPerDep = osv.queryBatch(resolved.stream()
                        .map(d -> new OsvClient.PackageQuery(d.coordinates(), d.version()))
                        .toList());
            } catch (LookupException e) {
                osvFailure = e.getMessage();
            }
        }

        // 2. Advisory details and Maven Central metadata, in parallel.
        Map<String, Vulnerability> details = new ConcurrentHashMap<>();
        Map<String, Object> centralResults = new ConcurrentHashMap<>(); // List<String> or failure message
        try (ExecutorService pool = Executors.newFixedThreadPool(PARALLELISM)) {
            List<Future<?>> futures = new ArrayList<>();
            if (idsPerDep != null) {
                Set<String> seen = new HashSet<>();
                for (int i = 0; i < resolved.size(); i++) {
                    String pkg = resolved.get(i).coordinates();
                    for (String id : idsPerDep.get(i)) {
                        String key = id + "|" + pkg;
                        if (seen.add(key)) {
                            futures.add(pool.submit(() -> {
                                try {
                                    details.put(key, osv.getVulnerability(id, pkg));
                                } catch (LookupException e) {
                                    details.put(key, Vulnerability.idOnly(id));
                                }
                            }));
                        }
                    }
                }
            }
            Set<String> packages = new LinkedHashSet<>();
            resolved.forEach(d -> packages.add(d.coordinates()));
            for (Dependency d : resolved) {
                if (packages.remove(d.coordinates())) {
                    futures.add(pool.submit(() -> {
                        try {
                            centralResults.put(d.coordinates(), central.allVersions(d.groupId(), d.artifactId()));
                        } catch (LookupException e) {
                            centralResults.put(d.coordinates(), e.getMessage());
                        }
                    }));
                }
            }
            for (Future<?> f : futures) {
                f.get();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("audit interrupted", e);
        } catch (ExecutionException e) {
            throw new IllegalStateException("audit task failed", e.getCause());
        }

        // 3. Assemble per-dependency results.
        releasesByPackage.clear();
        List<DependencyAudit> audits = new ArrayList<>();
        int resolvedIndex = 0;
        for (Dependency d : deps) {
            if (!d.isResolved()) {
                audits.add(new DependencyAudit(d, CheckStatus.SKIPPED, "version unresolved", List.of(),
                        CheckStatus.SKIPPED, "version unresolved", null, Gap.UNKNOWN, null, null, null));
                continue;
            }
            List<String> ids = idsPerDep == null ? null : idsPerDep.get(resolvedIndex);
            resolvedIndex++;
            audits.add(auditOne(d, ids, osvFailure, details, centralResults.get(d.coordinates())));
        }
        return new AuditReport(pom, Instant.now(clock), audits);
    }

    private DependencyAudit auditOne(Dependency d, List<String> ids, String osvFailure,
                                     Map<String, Vulnerability> details, Object central) {
        CheckStatus vulnCheck;
        String vulnNote = null;
        List<Vulnerability> vulns = new ArrayList<>();
        if (ids == null) {
            vulnCheck = CheckStatus.NOT_CHECKED;
            vulnNote = osvFailure;
        } else {
            vulnCheck = CheckStatus.OK;
            for (String id : ids) {
                vulns.add(details.get(id + "|" + d.coordinates()));
            }
            vulns = dropAliasDuplicates(vulns);
            List<String> missing = vulns.stream().filter(v -> !v.detailsAvailable()).map(Vulnerability::id).toList();
            if (!missing.isEmpty()) {
                vulnNote = "details unavailable for " + String.join(", ", missing);
            }
        }

        CheckStatus versionCheck;
        String versionNote = null;
        List<String> stable = null;
        String latest = null;
        Gap gap = Gap.UNKNOWN;
        if (central instanceof List<?> list) {
            @SuppressWarnings("unchecked")
            List<String> all = (List<String>) list;
            stable = Versions.stableReleases(all, d.version());
            if (stable.isEmpty()) {
                versionCheck = CheckStatus.NOT_CHECKED;
                versionNote = "no stable releases listed on Maven Central";
                stable = null;
            } else {
                versionCheck = CheckStatus.OK;
                releasesByPackage.put(d.coordinates(), stable);
                latest = stable.get(stable.size() - 1);
                gap = Versions.gap(d.version(), latest);
            }
        } else {
            versionCheck = CheckStatus.NOT_CHECKED;
            versionNote = String.valueOf(central);
        }

        String minSafe = null;
        Gap minSafeGap = null;
        String minSafeNote = null;
        if (!vulns.isEmpty()) {
            MinimumFixCalculator.MinimumFix fix = fixCalculator.calculate(d.version(), vulns, stable);
            minSafe = fix.version();
            minSafeNote = fix.note();
            if (fix.found()) {
                minSafeGap = Versions.gap(d.version(), fix.version());
            }
        }
        return new DependencyAudit(d, vulnCheck, vulnNote, List.copyOf(vulns), versionCheck, versionNote,
                latest, gap, minSafe, minSafeGap, minSafeNote);
    }

    /** OSV can list the same advisory under a GHSA id and a CVE id; keep one. */
    private static List<Vulnerability> dropAliasDuplicates(List<Vulnerability> vulns) {
        Map<String, Vulnerability> kept = new LinkedHashMap<>();
        Set<String> seenIds = new HashSet<>();
        // Prefer entries with details so the kept one is the informative one.
        List<Vulnerability> ordered = new ArrayList<>(vulns);
        ordered.sort((a, b) -> Boolean.compare(b.detailsAvailable(), a.detailsAvailable()));
        for (Vulnerability v : ordered) {
            if (v.allIds().stream().anyMatch(seenIds::contains)) {
                continue;
            }
            seenIds.addAll(v.allIds());
            kept.put(v.id(), v);
        }
        return new ArrayList<>(kept.values());
    }

    /** Stable releases (ascending) seen in the last audit for a package in the pom. */
    public Optional<List<String>> stableReleases(String groupId, String artifactId) {
        return Optional.ofNullable(releasesByPackage.get(groupId + ":" + artifactId));
    }
}
