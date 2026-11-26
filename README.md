# Maven Dependency Auditor

An AI agent that audits the direct dependencies of a `pom.xml` and writes a prioritized,
plain-English upgrade report (`audit-report.md`).

- **Known vulnerabilities** from [OSV.dev](https://osv.dev) (CVE/GHSA IDs, severity)
- **Outdated versions** against Maven Central (patch / minor / major, pre-releases ignored)
- **Minimum safe upgrade**: the lowest stable release that none of the known advisories affect
- **Prioritized actions** (fix now / plan soon / can wait), grouped and risk-flagged by an LLM (Gemini)

The tool only reads the pom. It never modifies project files; the only file it writes is the report.

## Requirements

- Java 21, Maven 3.9+
- Optional: a Gemini API key ([Google AI Studio](https://aistudio.google.com), free tier works)

## Build and run

```powershell
mvn package
```

```powershell
$env:GEMINI_API_KEY = "<your key>"
$env:GEMINI_MODEL = "gemini-3.5-flash-lite"
java -jar target/dependency-auditor.jar samples/vulnerable-pom.xml
```

The report is written to `audit-report.md` in the current directory, and a short summary is printed.

Without `GEMINI_API_KEY`/`GEMINI_MODEL`, or if the Gemini call fails (rate limit, network), the
auditor still writes the full report; the action list is then produced by simple rules and the
report says so.

Options:

- `--fail-on=critical|high|medium|low`: exit with code **2** if a non-test dependency has a
  vulnerability at that severity or worse (the report is still written). Used in CI.
  Dependencies that could not be checked do not fail the run; they are listed in the report.

Exit codes: `0` report written, `1` error, `2` findings at or above `--fail-on`.

Model IDs (checked Nov 2026): `gemini-3.5-flash-lite` (stable, light, best for free-tier limits)
or `gemini-3.8-flash` (stable, stronger). Avoid `gemini-2.5-flash`: it is deprecated.

## How it works

```
pom.xml ──► PomParser ──► AuditService ──────────────► AuditReport ──► MarkdownReportWriter ──► audit-report.md
            (+ ${property}   │  1 OSV querybatch                │              ▲
             resolution)     │  OSV vuln details (parallel)     │              │ action list
                             │  Maven Central metadata          ▼              │
                             │  version gap + min. fix     AgentPlanner ── Gemini via LangChain4j
                             └─ cached HTTP, honest              │  tools: auditAllDependencies
                                "not checked" on failure        │         listStableReleases
                                                                └─ fallback: RuleBasedPlanner
```

**Deterministic work in Java; judgment in the LLM.** Parsing, HTTP, version comparison, fix
calculation, counts and tables are plain Java and unit-tested. The model only writes the
prioritized action list: what to fix first, which upgrades belong together (e.g. three Spring
artifacts sharing one version), and which upgrades are risky.

### Agent concepts used here

- **Tool calling**: methods in `AuditorTools` are annotated with `@Tool`. LangChain4j sends their
  names, descriptions and parameter schemas to the model. The model does not run code: it replies
  "call `auditAllDependencies`", LangChain4j runs the Java method and sends the result back.
- **Agent loop**: model reply → tool runs → model reply … until the model returns plain text.
  Each round trip is one LLM request. `AiServices` (see `AgentPlanner`) runs this loop for the
  `AuditorAgent` interface.
- **System prompt** (`Prompts.SYSTEM`): the model's standing instructions, including the hard rules
  (use only tool data, never call an unchecked dependency safe).
- **Keeping the free tier happy**: one batch tool returns all dependencies at once, so a normal run is
  **2 LLM requests**. The loop is capped at 4 tool calls (`maxSequentialToolsInvocations`).
- **Guardrails**: the model has no write tool and no file-path parameter. Every `→ version` in its
  answer is checked against the audit data, and unknown versions are flagged in the report.

### Honesty rules

- A dependency whose version can't be resolved from this pom (parent POM, BOM, undefined property,
  version range) is listed as **unresolved**, not guessed.
- If OSV.dev or Maven Central can't be reached, the dependency is marked **not checked**, never
  "no vulnerabilities". HTTP errors are not cached; successful responses are cached for the run.
- If an advisory's details can't be fetched, it still counts as a vulnerability, and the minimum
  safe version is reported as unknown.

### Minimum safe version

For a vulnerable dependency, the auditor walks the stable releases above the current version in
ascending order and picks the first one that none of the advisories affect, evaluating OSV
`introduced` / `fixed` / `last_affected` ranges. This handles backports (e.g. log4j 2.12.x) and
advisories whose fix is reverted or superseded by a later advisory. Version flavors are preserved
(Guava `-jre` stays on `-jre`).

## GitHub Actions (any repo)

This repo provides a reusable workflow, [`.github/workflows/audit.yml`](.github/workflows/audit.yml).
To audit another Maven repo on every `pom.xml` change:

1. Copy [`ci/dependency-audit.yml`](ci/dependency-audit.yml) into that repo as
   `.github/workflows/dependency-audit.yml`. Set `pom:` if the pom is not at the root.
2. In that repo on GitHub: **Settings → Secrets and variables → Actions → New repository secret**,
   name `GEMINI_API_KEY`. (Optional: without it the action list is rule-based.)

Each run builds the auditor from this repo's `main`, audits the pom, shows the report on the run's
summary page, attaches `audit-report.md` as an artifact, and fails the check on critical
vulnerabilities (`fail-on: critical`; use `none` to never fail). Changes to this repo apply to
every caller on its next run. Pin `auditor-ref:` to a tag if you want controlled upgrades.

Pull requests from forks don't receive secrets, so they get the rule-based action list.

## Tests

```powershell
mvn test
```

The tests make no network or LLM calls. HTTP goes through `HttpFetcher`, which is replaced by
`FakeHttpFetcher` with fixtures, and the agent loop is exercised with a scripted `ChatModel`.

## Project layout

| Package | Responsibility |
|---|---|
| `pom` | Read the pom, resolve `${...}` properties |
| `version` | Maven version ordering, pre-release filtering, gap classification |
| `http` | `HttpFetcher`, JDK implementation with retry, per-run cache |
| `osv` | OSV.dev client, range matching, severity (incl. CVSS v3 scoring) |
| `central` | Maven Central `maven-metadata.xml` client |
| `audit` | Orchestration, minimum-fix calculation, result model |
| `agent` | LangChain4j tools, prompt, agent runner, rule-based fallback |
| `report` | Markdown rendering |

## Not yet (designed for)

- **Transitive dependencies**: feed `mvn dependency:tree` output in as another dependency source.
- **Abandoned libraries**: Maven Central metadata already carries `lastUpdated`.
- **License checks**: an additional per-dependency check.
- **Multi-module projects**: one run audits one pom; a matrix over module poms would cover all.
