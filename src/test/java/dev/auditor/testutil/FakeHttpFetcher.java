package dev.auditor.testutil;

import dev.auditor.http.HttpFetcher;
import dev.auditor.http.HttpResult;

import java.io.IOException;
import java.net.ConnectException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/** In-memory HTTP: canned GET responses, a POST handler, and hosts that act as unreachable. */
public final class FakeHttpFetcher implements HttpFetcher {

    public final Map<String, HttpResult> gets = new HashMap<>();
    public final Set<String> unreachablePrefixes = new HashSet<>();
    public Function<String, HttpResult> postHandler = body -> new HttpResult(500, "");
    public final List<String> calls = new ArrayList<>();

    public FakeHttpFetcher get(String url, String body) {
        gets.put(url, new HttpResult(200, body));
        return this;
    }

    @Override
    public synchronized HttpResult get(String url) throws IOException {
        calls.add("GET " + url);
        failIfUnreachable(url);
        return gets.getOrDefault(url, new HttpResult(404, "Not Found"));
    }

    @Override
    public synchronized HttpResult postJson(String url, String json) throws IOException {
        calls.add("POST " + url);
        failIfUnreachable(url);
        return postHandler.apply(json);
    }

    private void failIfUnreachable(String url) throws IOException {
        for (String prefix : unreachablePrefixes) {
            if (url.startsWith(prefix)) {
                throw new ConnectException("simulated network failure");
            }
        }
    }
}
