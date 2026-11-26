package dev.auditor.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.auditor.http.HttpFetcher;
import dev.auditor.http.HttpResult;
import dev.auditor.http.LookupException;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;
import java.util.Set;

/** OSV.dev client: batch query for IDs, then per-ID details. */
public final class OsvClient {

    public static final String DEFAULT_BASE_URL = "https://api.osv.dev/v1/";
    private static final int MAX_BATCH = 1000;
    private static final int MAX_PAGES = 10;

    /** One Maven package at one version. */
    public record PackageQuery(String name, String version) {
    }

    private final HttpFetcher http;
    private final String baseUrl;
    private final ObjectMapper json = new ObjectMapper();

    public OsvClient(HttpFetcher http) {
        this(http, DEFAULT_BASE_URL);
    }

    public OsvClient(HttpFetcher http, String baseUrl) {
        this.http = http;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
    }

    /**
     * Vulnerability IDs affecting each query, in the same order as the input.
     * All-or-nothing: if OSV can't be reached, this throws rather than returning empty lists.
     */
    public List<List<String>> queryBatch(List<PackageQuery> queries) throws LookupException {
        List<Set<String>> ids = new ArrayList<>();
        queries.forEach(q -> ids.add(new LinkedHashSet<>()));

        for (int start = 0; start < queries.size(); start += MAX_BATCH) {
            List<Integer> pending = new ArrayList<>();
            for (int i = start; i < Math.min(start + MAX_BATCH, queries.size()); i++) {
                pending.add(i);
            }
            Map<Integer, String> pageTokens = new HashMap<>();
            int pages = 0;
            while (!pending.isEmpty()) {
                if (++pages > MAX_PAGES) {
                    throw new LookupException("OSV returned more result pages than expected");
                }
                JsonNode results = postBatch(queries, pending, pageTokens).path("results");
                if (!results.isArray() || results.size() != pending.size()) {
                    throw new LookupException("OSV returned an unexpected response shape");
                }
                List<Integer> next = new ArrayList<>();
                for (int r = 0; r < results.size(); r++) {
                    int index = pending.get(r);
                    for (JsonNode v : results.get(r).path("vulns")) {
                        ids.get(index).add(v.path("id").asText());
                    }
                    String token = results.get(r).path("next_page_token").asText("");
                    if (!token.isEmpty()) {
                        pageTokens.put(index, token);
                        next.add(index);
                    }
                }
                pending = next;
            }
        }
        List<List<String>> out = new ArrayList<>();
        ids.forEach(s -> out.add(List.copyOf(s)));
        return out;
    }

    private JsonNode postBatch(List<PackageQuery> queries, List<Integer> indices, Map<Integer, String> pageTokens)
            throws LookupException {
        ObjectNode body = json.createObjectNode();
        ArrayNode arr = body.putArray("queries");
        for (int i : indices) {
            ObjectNode q = arr.addObject();
            q.putObject("package").put("ecosystem", "Maven").put("name", queries.get(i).name());
            q.put("version", queries.get(i).version());
            if (pageTokens.containsKey(i)) {
                q.put("page_token", pageTokens.get(i));
            }
        }
        HttpResult r;
        try {
            r = http.postJson(baseUrl + "querybatch", json.writeValueAsString(body));
        } catch (IOException e) {
            throw new LookupException("OSV.dev unreachable (" + e.getClass().getSimpleName() + ")", e);
        }
        if (!r.ok()) {
            throw new LookupException("OSV.dev returned HTTP " + r.status());
        }
        return readTree(r.body());
    }

    /** Full advisory, with ranges narrowed to {@code packageName} (groupId:artifactId). */
    public Vulnerability getVulnerability(String id, String packageName) throws LookupException {
        HttpResult r;
        try {
            r = http.get(baseUrl + "vulns/" + id);
        } catch (IOException e) {
            throw new LookupException("OSV.dev unreachable (" + e.getClass().getSimpleName() + ")", e);
        }
        if (!r.ok()) {
            throw new LookupException("OSV.dev returned HTTP " + r.status() + " for " + id);
        }
        return parseVulnerability(readTree(r.body()), packageName);
    }

    static Vulnerability parseVulnerability(JsonNode n, String packageName) {
        List<String> aliases = new ArrayList<>();
        n.path("aliases").forEach(a -> aliases.add(a.asText()));

        String summary = n.path("summary").asText("");
        if (summary.isBlank()) {
            String details = n.path("details").asText("").strip();
            summary = details.lines().findFirst().orElse("");
        }
        if (summary.length() > 200) {
            summary = summary.substring(0, 197) + "...";
        }

        Double score = null;
        for (JsonNode s : n.path("severity")) {
            if (s.path("type").asText().startsWith("CVSS_V3")) {
                OptionalDouble d = Cvss3.baseScore(s.path("score").asText());
                if (d.isPresent()) {
                    score = d.getAsDouble();
                    break;
                }
            }
        }
        Severity severity = Severity.fromLabel(n.path("database_specific").path("severity").asText(null));
        if (severity == Severity.UNKNOWN && score != null) {
            severity = Severity.fromScore(score);
        }

        List<Vulnerability.AffectedRange> ranges = new ArrayList<>();
        List<String> versions = new ArrayList<>();
        for (JsonNode affected : n.path("affected")) {
            JsonNode pkg = affected.path("package");
            if (!"Maven".equalsIgnoreCase(pkg.path("ecosystem").asText())
                    || !packageName.equals(pkg.path("name").asText())) {
                continue;
            }
            affected.path("versions").forEach(v -> versions.add(v.asText()));
            for (JsonNode range : affected.path("ranges")) {
                String type = range.path("type").asText();
                if ("GIT".equals(type)) {
                    continue;
                }
                List<Vulnerability.Event> events = new ArrayList<>();
                for (JsonNode e : range.path("events")) {
                    e.fields().forEachRemaining(f -> events.add(new Vulnerability.Event(f.getKey(), f.getValue().asText())));
                }
                ranges.add(new Vulnerability.AffectedRange(type, events));
            }
        }
        return new Vulnerability(n.path("id").asText(), aliases, summary, severity, score, ranges, versions, true);
    }

    private JsonNode readTree(String body) throws LookupException {
        try {
            return json.readTree(body);
        } catch (IOException e) {
            throw new LookupException("unreadable OSV.dev response", e);
        }
    }
}
