package io.openshield.core;

/**
 * Policy when a verified {@link ActorTier#TRUSTED} session exhibits non-human attack behavior
 * (mass distinct-record exfiltration, honeypot access with a bearer token, or extreme malware volume).
 */
public enum TrustedQuotaBehavior {
    /**
     * Recommended banking/healthcare grade defense:
     * Immediately revokes ONLY the compromised {@code sessionFingerprint} (HTTP 401 forcing re-authentication)
     * and triggers {@link io.openshield.core.telemetry.CompromisedSessionHandler} to notify both the user
     * (e.g. doctor) and platform admins.
     * <p>
     * A remote malware/attacker holding the stolen token is cut off permanently, while the real human
     * user can sign back in within seconds with a fresh token and zero multi-hour account lockout.
     */
    REVOKE_SESSION_AND_ALERT,

    /**
     * Logs anomaly telemetry without revoking or throttling the session.
     */
    ALERT_ONLY,

    /**
     * Applies standard HTTP 429 Token-Bucket throttling.
     */
    ENFORCE
}
