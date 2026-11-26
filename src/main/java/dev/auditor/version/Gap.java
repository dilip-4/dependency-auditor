package dev.auditor.version;

/** How far one version is behind another. */
public enum Gap {
    UP_TO_DATE("up to date", "none"),
    PATCH("patch", "low"),
    MINOR("minor", "low to moderate: check release notes"),
    MAJOR("major", "high: breaking changes likely"),
    UNKNOWN("unknown", "unknown: version scheme not comparable");

    private final String label;
    private final String risk;

    Gap(String label, String risk) {
        this.label = label;
        this.risk = risk;
    }

    public String label() {
        return label;
    }

    public String risk() {
        return risk;
    }
}
