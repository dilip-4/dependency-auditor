package dev.auditor.http;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * In-memory cache for one run. Caches successful responses and 404s (a definite answer);
 * never caches network errors or 5xx/429, so a later call can still try again.
 */
public final class CachingHttpFetcher implements HttpFetcher {

    private final HttpFetcher delegate;
    private final Map<String, HttpResult> cache = new ConcurrentHashMap<>();
    private final AtomicInteger networkCalls = new AtomicInteger();

    public CachingHttpFetcher(HttpFetcher delegate) {
        this.delegate = delegate;
    }

    @Override
    public HttpResult get(String url) throws IOException {
        String key = "GET " + url;
        HttpResult cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        networkCalls.incrementAndGet();
        return store(key, delegate.get(url));
    }

    @Override
    public HttpResult postJson(String url, String json) throws IOException {
        String key = "POST " + url + "\n" + json;
        HttpResult cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        networkCalls.incrementAndGet();
        return store(key, delegate.postJson(url, json));
    }

    private HttpResult store(String key, HttpResult result) {
        if (result.ok() || result.status() == 404) {
            cache.putIfAbsent(key, result);
        }
        return result;
    }

    public int networkCalls() {
        return networkCalls.get();
    }
}
