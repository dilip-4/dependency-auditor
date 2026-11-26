package dev.auditor.http;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** java.net.http implementation with timeouts and one retry on network errors, 429 and 5xx. */
public final class JdkHttpFetcher implements HttpFetcher {

    private static final String USER_AGENT = "dependency-auditor/1.0";
    private static final int ATTEMPTS = 2;

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    @Override
    public HttpResult get(String url) throws IOException {
        return send(request(url).GET().build());
    }

    @Override
    public HttpResult postJson(String url, String json) throws IOException {
        return send(request(url)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build());
    }

    private static HttpRequest.Builder request(String url) {
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("User-Agent", USER_AGENT);
    }

    private HttpResult send(HttpRequest request) throws IOException {
        IOException lastError = null;
        HttpResult last = null;
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            try {
                HttpResponse<String> r = client.send(request, HttpResponse.BodyHandlers.ofString());
                last = new HttpResult(r.statusCode(), r.body());
                if (r.statusCode() != 429 && r.statusCode() < 500) {
                    return last;
                }
            } catch (IOException e) {
                lastError = e;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
            if (attempt < ATTEMPTS) {
                sleep(1500);
            }
        }
        if (last != null) {
            return last;
        }
        throw lastError;
    }

    private static void sleep(long ms) throws IOException {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }
}
