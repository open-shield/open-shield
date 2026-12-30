package io.openshield.core.form;

/**
 * Outcome of {@link FormShield} bot-deception and timing verification on a public form submission.
 */
public enum FormViolation {
    NONE,
    HONEYPOT_FIELD_FILLED,
    TIMING_TOKEN_MISSING_OR_INVALID,
    SUBMITTED_TOO_FAST,
    TIMING_TOKEN_EXPIRED
}
