package io.openshield.core;

/**
 * Standardized reason why OpenShield flagged, throttled, or revoked an incoming request.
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
    TRUSTED_ANOMALY_OBSERVED
}
