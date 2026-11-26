package dev.auditor.osv;

import java.util.Locale;

/** Severity buckets, ordered most severe first. */
public enum Severity {
    CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN;

    /** GitHub advisory labels: CRITICAL, HIGH, MODERATE, LOW. */
    public static Severity fromLabel(String label) {
        if (label == null) {
            return UNKNOWN;
        }
        return switch (label.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> CRITICAL;
            case "HIGH" -> HIGH;
            case "MODERATE", "MEDIUM" -> MEDIUM;
            case "LOW" -> LOW;
            default -> UNKNOWN;
        };
    }

    /** Standard CVSS qualitative rating. */
    public static Severity fromScore(double score) {
        if (score >= 9.0) {
            return CRITICAL;
        }
        if (score >= 7.0) {
            return HIGH;
        }
        if (score >= 4.0) {
            return MEDIUM;
        }
        if (score > 0.0) {
            return LOW;
        }
        return UNKNOWN;
    }

    public String label() {
        return name().toLowerCase(Locale.ROOT);
    }

    public boolean isMoreSevereThan(Severity other) {
        return ordinal() < other.ordinal();
    }
}
