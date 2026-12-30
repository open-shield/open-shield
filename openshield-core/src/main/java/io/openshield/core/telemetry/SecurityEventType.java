package io.openshield.core.telemetry;

/**
 * High-level security event category for audit logging and Control Plane sync.
 */
public enum SecurityEventType {
    HONEYPOT_TRIGGERED,
    PATH_TRAVERSAL_DETECTED,
    PRE_AUTH_BURST_EXCEEDED,
    ENUMERATION_QUARANTINED,
    QUARANTINED_REQUEST_DROPPED,
    COST_QUOTA_EXCEEDED,
    TRUSTED_ACTOR_ANOMALY
}
