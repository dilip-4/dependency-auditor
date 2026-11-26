package dev.auditor.pom;

public class PomParseException extends Exception {
    public PomParseException(String message, Throwable cause) {
        super(message, cause);
    }

    public PomParseException(String message) {
        super(message);
    }
}
