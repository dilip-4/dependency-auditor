package dev.auditor.agent;

import dev.auditor.audit.AuditReport;
import dev.auditor.audit.AuditService;
import dev.auditor.audit.DependencyAudit;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.chat.listener.ChatModelListener;
import dev.langchain4j.model.chat.listener.ChatModelRequestContext;
import dev.langchain4j.model.googleai.GoogleAiGeminiChatModel;
import dev.langchain4j.service.AiServices;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Runs the LLM agent to write the action plan, falling back to rules if the model is unavailable. */
public final class AgentPlanner {

    /**
     * Cap on tool calls in one run. The normal path uses 1 (auditAllDependencies);
     * this leaves room for a couple of listStableReleases calls and stops runaway loops.
     */
    static final int MAX_TOOL_CALLS = 4;

    private static final Pattern RECOMMENDED = Pattern.compile("→\\s*`?([A-Za-z0-9][\\w.\\-+]*)`?");

    private final String apiKey;
    private final String modelName;
    /** Builds the chat model; the listener must be attached so LLM requests are counted. */
    private final Function<ChatModelListener, ChatModel> modelFactory;

    public AgentPlanner(String apiKey, String modelName) {
        this(apiKey, modelName, listener -> GoogleAiGeminiChatModel.builder()
                .apiKey(apiKey)
                .modelName(modelName)
                .temperature(0.2)
                .timeout(Duration.ofSeconds(120))
                .maxRetries(2)
                // Gemini 3 attaches a thought_signature to each function call and rejects the next
                // request (HTTP 400) unless it is sent back. LangChain4j only keeps it when both are on.
                .returnThinking(true)
                .sendThinking(true)
                .listeners(List.of(listener))
                .build());
    }

    /** For tests: plug in a scripted model instead of Gemini. */
    AgentPlanner(String apiKey, String modelName, Function<ChatModelListener, ChatModel> modelFactory) {
        this.apiKey = apiKey;
        this.modelName = modelName;
        this.modelFactory = modelFactory;
    }

    public ActionPlan plan(AuditReport report, AuditService service) {
        if (isBlank(apiKey) || isBlank(modelName)) {
            String missing = isBlank(apiKey) ? "GEMINI_API_KEY" : "GEMINI_MODEL";
            return RuleBasedPlanner.plan(report, missing + " is not set, so the action list was produced by rules");
        }

        AtomicInteger llmRequests = new AtomicInteger();
        ChatModel model = modelFactory.apply(new ChatModelListener() {
            @Override
            public void onRequest(ChatModelRequestContext ctx) {
                llmRequests.incrementAndGet();
            }
        });

        AuditorTools tools = new AuditorTools(report, service);
        AuditorAgent agent = AiServices.builder(AuditorAgent.class)
                .chatModel(model)
                .tools(tools)
                .systemMessage(Prompts.SYSTEM)
                .maxSequentialToolsInvocations(MAX_TOOL_CALLS)
                .build();

        String answer;
        try {
            answer = agent.writeActionPlan(Prompts.REQUEST);
        } catch (RuntimeException e) {
            ActionPlan fallback = RuleBasedPlanner.plan(report,
                    "the Gemini call failed (" + describe(e) + "), so the action list was produced by rules");
            return new ActionPlan(fallback.markdown(), fallback.source(), fallback.warnings(), llmRequests.get());
        }

        List<String> warnings = new ArrayList<>();
        if (tools.toolCalls() == 0) {
            warnings.add("The model answered without calling the audit tool; its list may not reflect the data.");
        }
        if (answer == null || answer.isBlank() || !answer.contains("###")) {
            ActionPlan fallback = RuleBasedPlanner.plan(report,
                    "the model returned no usable action list, so it was produced by rules");
            return new ActionPlan(fallback.markdown(), fallback.source(), fallback.warnings(), llmRequests.get());
        }
        warnings.addAll(checkVersions(answer, report));
        return new ActionPlan(clean(answer), "Gemini (" + modelName + ")", warnings, llmRequests.get());
    }

    /** Guardrail: every "→ version" the model wrote must be a version we actually know about. */
    static List<String> checkVersions(String markdown, AuditReport report) {
        Set<String> known = new HashSet<>();
        for (DependencyAudit a : report.dependencies()) {
            addIfNotNull(known, a.dependency().version());
            addIfNotNull(known, a.latestVersion());
            addIfNotNull(known, a.minimumSafeVersion());
            a.vulnerabilities().forEach(v -> known.addAll(v.fixedVersions()));
        }
        List<String> warnings = new ArrayList<>();
        Matcher m = RECOMMENDED.matcher(markdown);
        while (m.find()) {
            String v = m.group(1).replaceAll("[.,;:]+$", "");
            if (!known.contains(v)) {
                warnings.add("The AI recommended version " + v
                        + ", which does not appear in the audit data. Verify it before upgrading.");
            }
        }
        return warnings;
    }

    /** Strip a code fence or a top-level heading the model may have added around the list. */
    private static String clean(String answer) {
        String s = answer.strip();
        if (s.startsWith("```")) {
            s = s.replaceFirst("^```[a-zA-Z]*\\s*", "").replaceFirst("\\s*```$", "");
        }
        s = s.replaceFirst("^#{1,2} [^\\n]*\\n", "");
        return s.strip();
    }

    private static String describe(Throwable e) {
        String msg = e.getMessage();
        if (msg == null || msg.isBlank()) {
            return e.getClass().getSimpleName();
        }
        msg = msg.replaceAll("\\s+", " ");
        if (apiKeyLike(msg)) {
            msg = msg.replaceAll("AIza[0-9A-Za-z_\\-]{20,}", "[redacted]");
        }
        return msg.length() > 200 ? msg.substring(0, 197) + "..." : msg;
    }

    private static boolean apiKeyLike(String s) {
        return s.contains("AIza");
    }

    private static void addIfNotNull(Set<String> set, String v) {
        if (v != null) {
            set.add(v);
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
