package io.openshield.core.ai;

/**
 * Result of inspecting user or untrusted external text before sending it to an LLM.
 *
 * @param safe          True when no prompt-injection or delimiter-breakout attack was found
 * @param threatType    Detected threat category, or {@link PromptThreatType#NONE}
 * @param sanitizedText Text with invisible zero-width, Bidi override, and Unicode tag characters stripped
 * @param matchedRule   Diagnostic signature identifier
 */
public record PromptInspectionResult(
        boolean safe,
        PromptThreatType threatType,
        String sanitizedText,
        String matchedRule
) {
}
