package dev.auditor.pom;

import dev.auditor.util.Xml;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads the direct dependencies of a single pom.xml (read-only).
 * Includes &lt;dependencies&gt; and &lt;dependencyManagement&gt; of this file only;
 * parent POMs and imported BOMs are not fetched, so versions defined there are reported as unresolved.
 */
public final class PomParser {

    private record RawDep(String groupId, String artifactId, String version, String scope, String type) {
    }

    public List<Dependency> parse(Path pomFile) throws PomParseException {
        Document doc;
        try (InputStream in = Files.newInputStream(pomFile)) {
            doc = Xml.parse(in);
        } catch (IOException | SAXException e) {
            throw new PomParseException("Could not read " + pomFile + ": " + e.getMessage(), e);
        }
        Element project = doc.getDocumentElement();
        if (!"project".equals(Xml.name(project))) {
            throw new PomParseException(pomFile + " is not a Maven pom (root element is <" + Xml.name(project) + ">)");
        }

        PropertyResolver resolver = new PropertyResolver(collectProperties(project));

        List<RawDep> managed = readDeps(Xml.child(Xml.child(project, "dependencyManagement"), "dependencies"));
        List<RawDep> direct = readDeps(Xml.child(project, "dependencies"));

        // Versions managed in this same pom, keyed by resolved groupId:artifactId.
        Map<String, RawDep> managedByKey = new LinkedHashMap<>();
        for (RawDep m : managed) {
            managedByKey.putIfAbsent(key(m, resolver), m);
        }

        List<Dependency> result = new ArrayList<>();
        Set<String> directKeys = new HashSet<>();
        for (RawDep d : direct) {
            String key = key(d, resolver);
            directKeys.add(key);
            RawDep versionSource = d;
            if (d.version() == null && managedByKey.containsKey(key)) {
                versionSource = managedByKey.get(key);
            }
            result.add(toDependency(d, versionSource.version(), resolver, false));
        }
        for (RawDep m : managed) {
            if (!directKeys.contains(key(m, resolver))) {
                result.add(toDependency(m, m.version(), resolver, true));
            }
        }
        return result;
    }

    private static Map<String, String> collectProperties(Element project) {
        Map<String, String> props = new LinkedHashMap<>();
        Element parent = Xml.child(project, "parent");
        String parentGroupId = Xml.childText(parent, "groupId");
        String parentVersion = Xml.childText(parent, "version");
        String groupId = firstNonNull(Xml.childText(project, "groupId"), parentGroupId);
        String version = firstNonNull(Xml.childText(project, "version"), parentVersion);
        String artifactId = Xml.childText(project, "artifactId");

        putIfNotNull(props, "project.groupId", groupId);
        putIfNotNull(props, "pom.groupId", groupId);
        putIfNotNull(props, "project.artifactId", artifactId);
        putIfNotNull(props, "project.version", version);
        putIfNotNull(props, "pom.version", version);
        putIfNotNull(props, "project.parent.groupId", parentGroupId);
        putIfNotNull(props, "project.parent.version", parentVersion);

        for (Element p : Xml.children(Xml.child(project, "properties"), null)) {
            props.put(Xml.name(p), p.getTextContent().trim());
        }
        return props;
    }

    private static List<RawDep> readDeps(Element dependencies) {
        List<RawDep> list = new ArrayList<>();
        for (Element d : Xml.children(dependencies, "dependency")) {
            list.add(new RawDep(
                    Xml.childText(d, "groupId"),
                    Xml.childText(d, "artifactId"),
                    Xml.childText(d, "version"),
                    Xml.childText(d, "scope"),
                    Xml.childText(d, "type")));
        }
        return list;
    }

    private static Dependency toDependency(RawDep d, String rawVersion, PropertyResolver resolver, boolean managedOnly) {
        Resolution g = resolver.resolve(d.groupId());
        Resolution a = resolver.resolve(d.artifactId());
        String groupId = g.isResolved() ? g.value() : String.valueOf(d.groupId());
        String artifactId = a.isResolved() ? a.value() : String.valueOf(d.artifactId());
        String scope = d.scope() != null ? d.scope() : "compile";

        String reason = null;
        String version = null;
        if (!g.isResolved()) {
            reason = "groupId: " + g.reason();
        } else if (!a.isResolved()) {
            reason = "artifactId: " + a.reason();
        } else if (rawVersion == null) {
            reason = "no <version> in this pom (managed by a parent POM or an imported BOM)";
        } else {
            Resolution v = resolver.resolve(rawVersion);
            if (!v.isResolved()) {
                reason = v.reason();
            } else if (v.value().startsWith("[") || v.value().startsWith("(")) {
                reason = "version range " + v.value() + " is not supported";
            } else {
                version = v.value();
            }
        }
        return new Dependency(groupId, artifactId, rawVersion, version, scope, managedOnly, reason);
    }

    private static String key(RawDep d, PropertyResolver resolver) {
        Resolution g = resolver.resolve(d.groupId());
        Resolution a = resolver.resolve(d.artifactId());
        return (g.isResolved() ? g.value() : d.groupId()) + ":" + (a.isResolved() ? a.value() : d.artifactId());
    }

    private static void putIfNotNull(Map<String, String> map, String k, String v) {
        if (v != null) {
            map.put(k, v);
        }
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }
}
