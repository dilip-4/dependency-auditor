package dev.auditor.audit;

public enum CheckStatus {
    /** The check ran and its result is trustworthy. */
    OK,
    /** The data source could not be reached or did not answer: we do NOT know the result. */
    NOT_CHECKED,
    /** The check was not attempted (e.g. version unresolved). */
    SKIPPED
}
