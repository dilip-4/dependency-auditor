package dev.auditor;

import dev.auditor.agent.ActionPlan;
import dev.auditor.agent.AgentPlanner;
import dev.auditor.audit.AuditReport;
import dev.auditor.audit.AuditService;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.central.MavenCentralClient;
import dev.auditor.http.CachingHttpFetcher;
import dev.auditor.http.JdkHttpFetcher;
import dev.auditor.osv.OsvClient;
import dev.auditor.osv.Severity;
import dev.auditor.pom.PomParseException;
import dev.auditor.pom.PomParser;
import dev.auditor.report.MarkdownReportWriter;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;

/**
 * Usage: java -jar dependency-auditor.jar /path/to/pom.xml
 *
 * <p>Exit codes: 0 = report written, 1 = error. (Reserved for later: 2 = build-failing findings in CI.)
 */
public final class Main {

    static final String REPORT_FILE = "audit-report.md";

    public static void main(String[] args) {
        // Keep library logging quiet; our own output goes to the console directly.
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");
        System.exit(run(args, new PrintStream(System.out, true, StandardCharsets.UTF_8)));
    }

    static int run(String[] args, PrintStream out) {
        if (args.length != 1 || args[0].startsWith("-")) {
            out.println("Usage: java -jar dependency-auditor.jar /path/to/pom.xml");
            out.println("Environment: GEMINI_API_KEY and GEMINI_MODEL (e.g. gemini-3.5-flash-lite) enable the AI action list.");
            return 1;
        }
        Path pom = Path.of(args[0]);
        if (!Files.isRegularFile(pom)) {
            out.println("Not a file: " + pom.toAbsolutePath());
            return 1;
        }

        CachingHttpFetcher http = new CachingHttpFetcher(new JdkHttpFetcher());
        AuditService service = new AuditService(new PomParser(), new OsvClient(http), new MavenCentralClient(http),
                Clock.systemUTC());

        out.println("Auditing " + pom.toAbsolutePath().normalize() + " ...");
        AuditReport report;
        try {
            report = service.audit(pom);
        } catch (PomParseException e) {
            out.println("Could not parse the pom: " + e.getMessage());
            return 1;
        }
        out.println("Checked " + report.dependencies().size() + " dependencies (" + http.networkCalls()
                + " HTTP requests to OSV.dev and Maven Central).");

        String model = System.getenv("GEMINI_MODEL");
        if (model != null && !model.isBlank()) {
            out.println("Asking " + model + " to prioritize the findings ...");
        }
        ActionPlan plan = new AgentPlanner(System.getenv("GEMINI_API_KEY"), model).plan(report, service);

        Path output = Path.of(REPORT_FILE);
        try {
            new MarkdownReportWriter().write(report, plan, output);
        } catch (IOException e) {
            out.println("Could not write the report: " + e.getMessage());
            return 1;
        }

        printSummary(out, report, plan, output);
        return 0;
    }

    private static void printSummary(PrintStream out, AuditReport report, ActionPlan plan, Path output) {
        out.println();
        // Plain ASCII on the console: Windows terminals often aren't UTF-8 and would garble "·".
        out.println("Summary: " + MarkdownReportWriter.summaryLine(report).replace(" · ", " | "));

        List<DependencyAudit> urgent = report.dependencies().stream()
                .filter(DependencyAudit::isVulnerable)
                .filter(a -> a.highestSeverity() == Severity.CRITICAL || a.highestSeverity() == Severity.HIGH)
                .filter(a -> !a.dependency().isTestScope())
                .toList();
        if (!urgent.isEmpty()) {
            out.println("Fix now:");
            for (DependencyAudit a : urgent) {
                out.println("  - " + a.dependency().coordinates() + " " + a.dependency().version() + " -> "
                        + (a.minimumSafeVersion() != null ? a.minimumSafeVersion() : "no safe version known")
                        + " (" + a.highestSeverity().label() + ")");
            }
        }
        if (!report.notChecked().isEmpty()) {
            out.println("Warning: " + report.notChecked().size()
                    + " dependencies could not be fully checked (see the report).");
        }
        out.println("Action list: " + plan.source()
                + (plan.llmRequests() > 0 ? " (" + plan.llmRequests() + " LLM requests)" : ""));
        for (String w : plan.warnings()) {
            out.println("  note: " + w);
        }
        out.println("Report written to " + output.toAbsolutePath().normalize());
    }
}
