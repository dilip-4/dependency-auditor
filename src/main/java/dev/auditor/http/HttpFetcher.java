package dev.auditor.http;

import java.io.IOException;

/** The only way the auditor talks to the network. Tests replace it with a fake. */
public interface HttpFetcher {

    /** @throws IOException if the server could not be reached */
    HttpResult get(String url) throws IOException;

    /** @throws IOException if the server could not be reached */
    HttpResult postJson(String url, String json) throws IOException;
}
