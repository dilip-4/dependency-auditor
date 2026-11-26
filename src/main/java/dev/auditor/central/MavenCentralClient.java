package dev.auditor.central;

import dev.auditor.http.HttpFetcher;
import dev.auditor.http.HttpResult;
import dev.auditor.http.LookupException;
import dev.auditor.util.Xml;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Reads the list of published versions from Maven Central's maven-metadata.xml. */
public final class MavenCentralClient {

    public static final String DEFAULT_BASE_URL = "https://repo1.maven.org/maven2/";

    private final HttpFetcher http;
    private final String baseUrl;

    public MavenCentralClient(HttpFetcher http) {
        this(http, DEFAULT_BASE_URL);
    }

    public MavenCentralClient(HttpFetcher http, String baseUrl) {
        this.http = http;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
    }

    public String metadataUrl(String groupId, String artifactId) {
        return baseUrl + groupId.replace('.', '/') + "/" + artifactId + "/maven-metadata.xml";
    }

    /** All published versions, in metadata order (includes pre-releases). */
    public List<String> allVersions(String groupId, String artifactId) throws LookupException {
        String url = metadataUrl(groupId, artifactId);
        HttpResult r;
        try {
            r = http.get(url);
        } catch (IOException e) {
            throw new LookupException("Maven Central unreachable (" + e.getClass().getSimpleName() + ")", e);
        }
        if (r.status() == 404) {
            throw new LookupException("not found on Maven Central (private artifact, or published elsewhere)");
        }
        if (!r.ok()) {
            throw new LookupException("Maven Central returned HTTP " + r.status());
        }
        try {
            Element versioning = Xml.child(Xml.parse(r.body()).getDocumentElement(), "versioning");
            List<String> versions = new ArrayList<>();
            for (Element v : Xml.children(Xml.child(versioning, "versions"), "version")) {
                String text = v.getTextContent().trim();
                if (!text.isEmpty()) {
                    versions.add(text);
                }
            }
            if (versions.isEmpty()) {
                throw new LookupException("Maven Central metadata lists no versions");
            }
            return versions;
        } catch (IOException | SAXException e) {
            throw new LookupException("unreadable Maven Central metadata", e);
        }
    }
}
