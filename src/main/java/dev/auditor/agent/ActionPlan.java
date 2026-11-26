package dev.auditor.agent;

import java.util.List;

/**
 * The prioritized-actions section of the report.
 *
 * @param markdown    body of the section (### Fix now / ### Plan soon / ### Can wait)
 * @param source      who wrote it, e.g. "Gemini (gemini-3.5-flash-lite)" or "rule-based fallback"
 * @param warnings    problems found while producing or checking it (shown in the report)
 * @param llmRequests requests actually sent to the model
 */
public record ActionPlan(String markdown, String source, List<String> warnings, int llmRequests) {
}
