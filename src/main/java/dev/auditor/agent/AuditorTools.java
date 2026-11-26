package dev.auditor.agent;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.auditor.audit.AuditReport;
import dev.auditor.audit.AuditService;
import dev.auditor.audit.CheckStatus;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The tools the model may call. LangChain4j turns each @Tool method into a function declaration
 * the model can request; the method runs here in Java and its return value goes back to the model.
 *
 * <p>Deliberately read-only: no tool writes files or accepts a file path, so the model cannot
 * touch the project even if it wanted to.
 */
public final class AuditorTools {

    private static final int MAX_RELEASES_LISTED = 40;

    private final AuditReport report;
    private final AuditService service;
    private final ObjectMapper json = new ObjectMapper();
    private final AtomicInteger toolCalls = new AtomicInteger();

    /** The audit has already run (deterministically); the tools serve its results to the model. */
    public AuditorTools(AuditReport report, AuditService service) {
        this.report = report;
        this.service = service;
    }

    @Tool(name = "auditAllDependencies", value = {
            "Returns the complete audit of every dependency declared in the project's pom.xml, in one batch:",
            "known vulnerabilities from OSV.dev (ids, severity, summary, fixed versions), the latest stable",
            "version on Maven Central, the version gap (patch/minor/major), and the minimum safe upgrade.",
            "Call it once; it contains all the data needed for the report."})
    public String auditAllDependencies() {
        toolCalls.incrementAndGet();
        return toJson(auditPayload(report));
    }

    @Tool(name = "listStableReleases", value = {
            "Lists the most recent stable released versions (oldest first) of a dependency declared in the pom.",
            "Only needed to reason about an upgrade path, e.g. whether a fix exists within the current major line."})
    public String listStableReleases(@P("groupId of a dependency in the pom") String groupId,
                                     @P("artifactId of a dependency in the pom") String artifactId) {
        toolCalls.incrementAndGet();
        return service.stableReleases(groupId, artifactId)
                .map(list -> {
                    List<String> tail = list.subList(Math.max(0, list.size() - MAX_RELEASES_LISTED), list.size());
                    return toJson(Map.of("dependency", groupId + ":" + artifactId, "stableReleases", tail));
                })
                .orElse("{\"error\":\"no release data for " + groupId + ":" + artifactId
                        + " (not in the pom, or Maven Central was not reachable)\"}");
    }

    public int toolCalls() {
        return toolCalls.get();
    }

    /** Compact, model-friendly view of the report. Public so tests can inspect exactly what the model sees. */
    public static Map<String, Object> auditPayload(AuditReport report) {
        Map<String, Object> counts = new LinkedHashMap<>();
        report.vulnerabilityCounts().forEach((s, n) -> {
            if (s != Severity.UNKNOWN || n > 0) {
                counts.put(s.label(), n);
            }
        });

        List<Map<String, Object>> deps = new ArrayList<>();
        for (DependencyAudit a : report.dependencies()) {
            Dependency d = a.dependency();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dependency", d.coordinates());
            m.put("scope", d.scope() + (d.managedOnly() ? " (dependencyManagement only)" : ""));
            m.put("status", a.status().label());
            if (!d.isResolved()) {
                m.put("declaredVersion", d.declaredVersion());
                m.put("unresolvedReason", d.unresolvedReason());
                deps.add(m);
                continue;
            }
            m.put("currentVersion", d.version());
            m.put("vulnerabilityCheck", checkText(a.vulnerabilityCheck(), a.vulnerabilityCheckNote()));
            m.put("versionCheck", checkText(a.versionCheck(), a.versionCheckNote()));
            if (a.latestVersion() != null) {
                m.put("latestStableVersion", a.latestVersion());
                m.put("gapToLatest", a.gap().label());
            }
            if (a.isVulnerable()) {
                List<Map<String, Object>> vulns = new ArrayList<>();
                for (Vulnerability v : a.vulnerabilities()) {
                    Map<String, Object> vm = new LinkedHashMap<>();
                    vm.put("id", v.displayId());
                    List<String> otherIds = v.allIds().stream().filter(i -> !i.equals(v.displayId())).toList();
                    if (!otherIds.isEmpty()) {
                        vm.put("aliases", otherIds);
                    }
                    vm.put("severity", v.severity().label());
                    if (v.cvssScore() != null) {
                        vm.put("cvss", v.cvssScore());
                    }
                    vm.put("summary", v.summary());
                    vm.put("fixedIn", v.fixedVersions());
                    vulns.add(vm);
                }
                m.put("vulnerabilities", vulns);
                m.put("minimumSafeVersion", a.minimumSafeVersion());
                if (a.minimumSafeGap() != null) {
                    m.put("minimumSafeUpgradeGap", a.minimumSafeGap().label());
                }
                if (a.minimumSafeNote() != null) {
                    m.put("minimumSafeNote", a.minimumSafeNote());
                }
            }
            deps.add(m);
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("pom", report.pom().getFileName().toString());
        payload.put("vulnerabilityCountsBySeverity", counts);
        payload.put("outdatedDependencies", report.outdatedCount());
        payload.put("dependencies", deps);
        return payload;
    }

    private static String checkText(CheckStatus status, String note) {
        return switch (status) {
            case OK -> note == null ? "ok" : "ok (" + note + ")";
            case NOT_CHECKED -> "NOT CHECKED: " + note;
            case SKIPPED -> "skipped: " + note;
        };
    }

    private String toJson(Object o) {
        try {
            return json.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
