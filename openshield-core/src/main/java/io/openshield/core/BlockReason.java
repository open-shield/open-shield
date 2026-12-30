package io.openshield.core;

/**
 * Standardized reason why OpenShield flagged or blocked an incoming request.
 */
public enum BlockReason {
    NONE,
    QUARANTINED,
    HONEYPOT_TRAP,
    PATH_TRAVERSAL,
    PRE_AUTH_BURST,
    ENUMERATION_THRESHOLD,
    COST_QUOTA_EXCEEDED,
    TRUSTED_ANOMALY_OBSERVED
}
