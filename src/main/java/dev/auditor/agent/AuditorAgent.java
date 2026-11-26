package dev.auditor.agent;

/**
 * The agent's interface. LangChain4j's AiServices generates the implementation: calling
 * {@link #writeActionPlan} sends the message to the model, runs any tools it asks for,
 * feeds the results back, and returns the model's final text.
 */
public interface AuditorAgent {

    String writeActionPlan(String request);
}
