package dev.auditor.http;

/** A data source could not answer. The message is shown in the report as the "not checked" reason. */
public class LookupException extends Exception {
    public LookupException(String message) {
        super(message);
    }

    public LookupException(String message, Throwable cause) {
        super(message, cause);
    }
}
