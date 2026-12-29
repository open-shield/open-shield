package io.openshield.core;

/**
 * Operating mode for the OpenShield engine.
 */
public enum ShieldMode {
    /**
     * Actively blocks malicious requests (403 / 429) and enforces quarantines.
     */
    ENFORCE,

    /**
     * Dry-run / shadow mode: evaluates every rule and emits security telemetry
     * events, but never blocks traffic. Ideal for onboarding new SaaS tenants safely.
     */
    OBSERVE
}
