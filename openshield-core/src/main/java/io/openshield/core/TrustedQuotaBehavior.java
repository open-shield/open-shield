package io.openshield.core;

/**
 * Policy when a verified {@link ActorTier#TRUSTED} user exceeds their high anomaly token threshold.
 */
public enum TrustedQuotaBehavior {
    /**
     * Guarantees 0% false-positive blocks on human professionals (doctors/admins):
     * requests are ALWAYS allowed through, while emitting a {@code TRUSTED_ACTOR_ANOMALY}
     * security event to alert operators of potential session hijack / malware scraping.
     */
    ALERT_ONLY,

    /**
     * Enforces HTTP 429 throttling even on trusted roles once their generous bucket empties.
     */
    ENFORCE
}
