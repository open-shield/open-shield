package io.openshield.core.ai;

/**
 * Specific category of prompt manipulation detected by {@link AiPromptShield}.
 */
public enum PromptThreatType {
    NONE,
    UNICODE_ASCII_SMUGGLING,
    ROLE_DELIMITER_BREAKOUT,
    INSTRUCTION_OVERRIDE_INJECTION,
    SYSTEM_PROMPT_EXFILTRATION,
    EXCESSIVE_PROMPT_LENGTH
}
