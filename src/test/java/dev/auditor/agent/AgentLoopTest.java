package dev.auditor.agent;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.CheckStatus;
import dev.auditor.audit.DependencyAudit;
import dev.auditor.osv.Severity;
import dev.auditor.osv.Vulnerability;
import dev.auditor.pom.Dependency;
import dev.auditor.version.Gap;
import dev.langchain4j.agent.tool.ToolExecutionRequest;
import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.ToolExecutionResultMessage;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.chat.listener.ChatModelListener;
import dev.langchain4j.model.chat.request.ChatRequest;
import dev.langchain4j.model.chat.response.ChatResponse;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Exercises the real LangChain4j agent loop (AiServices + @Tool) with a scripted model instead of Gemini:
 * no network, no API key.
 */
class AgentLoopTest {

    /** A fake LLM that replays scripted replies and records what it was sent. */
    static final class ScriptedModel implements ChatModel {
        final List<Function<ChatRequest, AiMessage>> script;
        final List<ChatRequest> requests = new ArrayList<>();
        final ChatModelListener listener;

        ScriptedModel(ChatModelListener listener, List<Function<ChatRequest, AiMessage>> script) {
            this.listener = listener;
            this.script = script;
        }

        @Override
        public ChatResponse doChat(ChatRequest request) {
            requests.add(request);
            int turn = Math.min(requests.size() - 1, script.size() - 1);
            return ChatResponse.builder().aiMessage(script.get(turn).apply(request)).build();
        }

        @Override
        public List<ChatModelListener> listeners() {
            return List.of(listener);
        }
    }

    private static AuditReport report() {
        Vulnerability v = new Vulnerability("GHSA-jfh8-c2jp-5v3q", List.of("CVE-2021-44228"), "RCE", Severity.CRITICAL,
                10.0, List.of(new Vulnerability.AffectedRange("ECOSYSTEM", List.of(
                new Vulnerability.Event("introduced", "2.13.0"), new Vulnerability.Event("fixed", "2.15.0")))),
                List.of(), true);
        DependencyAudit log4j = new DependencyAudit(
                new Dependency("org.apache.logging.log4j", "log4j-core", "2.14.1", "2.14.1", "compile", false, null),
                CheckStatus.OK, null, List.of(v), CheckStatus.OK, null, "2.24.3", Gap.MINOR, "2.15.0", Gap.MINOR, null);
        return new AuditReport(Path.of("pom.xml"), Instant.EPOCH, List.of(log4j));
    }

    private static AiMessage callAuditTool(ChatRequest r) {
        return AiMessage.from(ToolExecutionRequest.builder().id("1").name("auditAllDependencies").arguments("{}").build());
    }

    @Test
    void modelCallsTheBatchToolThenWritesThePlan() {
        ScriptedModel[] holder = new ScriptedModel[1];
        AgentPlanner planner = new AgentPlanner("key", "scripted", listener -> holder[0] = new ScriptedModel(listener, List.of(
                AgentLoopTest::callAuditTool,
                r -> AiMessage.from("""
                        ### Fix now
                        - **org.apache.logging.log4j:log4j-core** `2.14.1` → `2.15.0`. Fixes CVE-2021-44228 (critical).
                        ### Plan soon
                        _Nothing here._
                        ### Can wait
                        _Nothing here._"""))));

        ActionPlan plan = planner.plan(report(), null);

        assertThat(plan.source()).isEqualTo("Gemini (scripted)");
        assertThat(plan.warnings()).isEmpty();
        assertThat(plan.markdown()).startsWith("### Fix now");
        assertThat(plan.llmRequests()).isEqualTo(2);

        ScriptedModel model = holder[0];
        // The model was offered our two tools...
        assertThat(model.requests.get(0).toolSpecifications())
                .extracting(s -> s.name()).containsExactlyInAnyOrder("auditAllDependencies", "listStableReleases");
        // ...and on the second turn received the tool result containing the audit data.
        List<ChatMessage> second = model.requests.get(1).messages();
        ToolExecutionResultMessage result = (ToolExecutionResultMessage) second.get(second.size() - 1);
        assertThat(result.text()).contains("\"minimumSafeVersion\":\"2.15.0\"").contains("CVE-2021-44228");
    }

    @Test
    void runawayToolLoopIsCappedAndFallsBackToRules() {
        ScriptedModel[] holder = new ScriptedModel[1];
        AgentPlanner planner = new AgentPlanner("key", "scripted",
                listener -> holder[0] = new ScriptedModel(listener, List.of(AgentLoopTest::callAuditTool)));

        ActionPlan plan = planner.plan(report(), null);

        assertThat(plan.source()).isEqualTo("rule-based fallback");
        assertThat(plan.warnings()).singleElement().asString().contains("Gemini call failed");
        assertThat(holder[0].requests.size()).isLessThanOrEqualTo(AgentPlanner.MAX_TOOL_CALLS + 1);
    }

    @Test
    void inventedVersionIsFlagged() {
        AgentPlanner planner = new AgentPlanner("key", "scripted", listener -> new ScriptedModel(listener, List.of(
                AgentLoopTest::callAuditTool,
                r -> AiMessage.from("### Fix now\n- **log4j-core** `2.14.1` → `2.99.0`."))));

        ActionPlan plan = planner.plan(report(), null);

        assertThat(plan.warnings()).singleElement().asString().contains("2.99.0");
    }
}
