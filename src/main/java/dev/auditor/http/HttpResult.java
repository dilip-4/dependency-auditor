package dev.auditor.http;

public record HttpResult(int status, String body) {
    public boolean ok() {
        return status >= 200 && status < 300;
    }
}
