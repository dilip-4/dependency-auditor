package dev.auditor.pom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PomParserTest {

    @TempDir
    Path dir;

    private static final String POM = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>org.example</groupId>
                <artifactId>parent</artifactId>
                <version>1.5.0</version>
              </parent>
              <artifactId>app</artifactId>
              <properties>
                <jackson.version>2.9.8</jackson.version>
                <lib.base>1.2</lib.base>
                <lib.version>${lib.base}.3</lib.version>
                <a.version>${b.version}</a.version>
                <b.version>${a.version}</b.version>
              </properties>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>org.managed</groupId>
                    <artifactId>managed-lib</artifactId>
                    <version>4.0.1</version>
                  </dependency>
                  <dependency>
                    <groupId>org.bom</groupId>
                    <artifactId>some-bom</artifactId>
                    <version>2.0</version>
                    <type>pom</type>
                    <scope>import</scope>
                  </dependency>
                </dependencies>
              </dependencyManagement>
              <dependencies>
                <dependency>
                  <groupId>com.fasterxml.jackson.core</groupId>
                  <artifactId>jackson-databind</artifactId>
                  <version>${jackson.version}</version>
                </dependency>
                <dependency>
                  <groupId>org.lib</groupId>
                  <artifactId>nested</artifactId>
                  <version>${lib.version}</version>
                </dependency>
                <dependency>
                  <groupId>${project.groupId}</groupId>
                  <artifactId>sibling</artifactId>
                  <version>${project.version}</version>
                </dependency>
                <dependency>
                  <groupId>org.managed</groupId>
                  <artifactId>managed-lib</artifactId>
                </dependency>
                <dependency>
                  <groupId>org.springframework.boot</groupId>
                  <artifactId>spring-boot-starter-web</artifactId>
                </dependency>
                <dependency>
                  <groupId>org.undefined</groupId>
                  <artifactId>undefined</artifactId>
                  <version>${undefined.version}</version>
                </dependency>
                <dependency>
                  <groupId>org.cycle</groupId>
                  <artifactId>cycle</artifactId>
                  <version>${a.version}</version>
                </dependency>
                <dependency>
                  <groupId>org.range</groupId>
                  <artifactId>range</artifactId>
                  <version>[1.0,2.0)</version>
                </dependency>
                <dependency>
                  <groupId>junit</groupId>
                  <artifactId>junit</artifactId>
                  <version>4.12</version>
                  <scope>test</scope>
                </dependency>
              </dependencies>
            </project>
            """;

    private List<Dependency> parse(String xml) throws Exception {
        Path pom = dir.resolve("pom.xml");
        Files.writeString(pom, xml);
        return new PomParser().parse(pom);
    }

    private static Dependency find(List<Dependency> deps, String artifactId) {
        return deps.stream().filter(d -> d.artifactId().equals(artifactId)).findFirst().orElseThrow();
    }

    @Test
    void resolvesPropertiesDefinedInThePom() throws Exception {
        List<Dependency> deps = parse(POM);
        Dependency jackson = find(deps, "jackson-databind");
        assertThat(jackson.version()).isEqualTo("2.9.8");
        assertThat(jackson.declaredVersion()).isEqualTo("${jackson.version}");
        assertThat(jackson.scope()).isEqualTo("compile");
    }

    @Test
    void resolvesNestedProperties() throws Exception {
        assertThat(find(parse(POM), "nested").version()).isEqualTo("1.2.3");
    }

    @Test
    void projectVersionAndGroupIdAreInheritedFromParentDeclaration() throws Exception {
        Dependency sibling = find(parse(POM), "sibling");
        assertThat(sibling.groupId()).isEqualTo("org.example");
        assertThat(sibling.version()).isEqualTo("1.5.0");
    }

    @Test
    void usesVersionFromDependencyManagementInSamePom() throws Exception {
        List<Dependency> deps = parse(POM);
        Dependency managed = find(deps, "managed-lib");
        assertThat(managed.version()).isEqualTo("4.0.1");
        assertThat(managed.managedOnly()).isFalse();
        assertThat(deps.stream().filter(d -> d.artifactId().equals("managed-lib"))).hasSize(1);
    }

    @Test
    void managedOnlyEntriesAreIncludedAndFlagged() throws Exception {
        Dependency bom = find(parse(POM), "some-bom");
        assertThat(bom.managedOnly()).isTrue();
        assertThat(bom.scope()).isEqualTo("import");
        assertThat(bom.version()).isEqualTo("2.0");
    }

    @Test
    void missingVersionIsUnresolvedNotGuessed() throws Exception {
        Dependency starter = find(parse(POM), "spring-boot-starter-web");
        assertThat(starter.isResolved()).isFalse();
        assertThat(starter.unresolvedReason()).contains("parent POM or an imported BOM");
    }

    @Test
    void undefinedPropertyIsUnresolved() throws Exception {
        Dependency d = find(parse(POM), "undefined");
        assertThat(d.isResolved()).isFalse();
        assertThat(d.unresolvedReason()).contains("${undefined.version}").contains("not defined");
    }

    @Test
    void circularPropertiesAreDetected() throws Exception {
        Dependency d = find(parse(POM), "cycle");
        assertThat(d.isResolved()).isFalse();
        assertThat(d.unresolvedReason()).contains("circular");
    }

    @Test
    void versionRangesAreUnresolved() throws Exception {
        Dependency d = find(parse(POM), "range");
        assertThat(d.isResolved()).isFalse();
        assertThat(d.unresolvedReason()).contains("range");
    }

    @Test
    void keepsScope() throws Exception {
        assertThat(find(parse(POM), "junit").isTestScope()).isTrue();
    }

    @Test
    void rejectsNonPomXml() {
        assertThatThrownBy(() -> parse("<settings/>"))
                .isInstanceOf(PomParseException.class)
                .hasMessageContaining("not a Maven pom");
    }

    @Test
    void rejectsDoctypeToPreventXxe() {
        String xxe = """
                <?xml version="1.0"?>
                <!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]>
                <project><artifactId>&x;</artifactId></project>
                """;
        assertThatThrownBy(() -> parse(xxe)).isInstanceOf(PomParseException.class);
    }

    @Test
    void neverModifiesThePom() throws Exception {
        Path pom = dir.resolve("pom.xml");
        Files.writeString(pom, POM);
        long before = Files.getLastModifiedTime(pom).toMillis();
        new PomParser().parse(pom);
        assertThat(Files.readString(pom)).isEqualTo(POM);
        assertThat(Files.getLastModifiedTime(pom).toMillis()).isEqualTo(before);
    }
}
