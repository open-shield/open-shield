package io.openshield.core;

/**
 * Standardized reason why OpenShield flagged, throttled, or revoked an incoming request or AI call.
 */
public enum BlockReason {
    NONE,
    QUARANTINED,
    HONEYPOT_TRAP,
    PATH_TRAVERSAL,
    PRE_AUTH_BURST,
    ENUMERATION_THRESHOLD,
    COST_QUOTA_EXCEEDED,
    EXFILTRATION_VELOCITY_EXCEEDED,
    SESSION_REVOKED,
    TRUSTED_ANOMALY_OBSERVED,
    FORM_BOT_DETECTED,
    CROSS_SITE_MUTATION_BLOCKED,
    OFFENSIVE_SCANNER_UA,
    AI_PROMPT_INJECTION,
    AI_WALLET_BUDGET_EXCEEDED,
    BOLA_IDOR_ATTEMPT
}
