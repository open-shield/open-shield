package io.openshield.core.telemetry;

import io.openshield.core.ActorTier;
import io.openshield.core.BlockReason;

import java.time.Instant;

/**
 * Rich notification payload fired when an authenticated session is detected as compromised
 * (e.g., stolen session token exfiltrating many distinct records or hitting a honeypot trap).
 *
 * @param timestamp                 When the compromise was detected
 * @param actorId                   Authenticated user ID (so the host app can revoke IdP sessions &amp; email the user!)
 * @param actorTier                 Privilege tier of the user (e.g. {@link ActorTier#TRUSTED} for a Doctor)
 * @param sessionFingerprint        SHA-256 hash of the revoked token (never the raw bearer token)
 * @param actorHash                 GDPR-anonymized IP/actor correlation hash
 * @param triggerReason             Exact detection trigger ({@code EXFILTRATION_VELOCITY_EXCEEDED}, {@code HONEYPOT_TRAP}, etc.)
 * @param sanitizedPath             Sanitized request path that triggered revocation
 * @param distinctResourcesAccessed Count of distinct protected records accessed in the window (0 if non-DLP trigger)
 * @param matchedRule               Diagnostic rule name
 * @param sessionRevoked            True if OpenShield actively fenced the session (false in {@code OBSERVE} mode)
 */
public record CompromisedSessionEvent(
        Instant timestamp,
        String actorId,
        ActorTier actorTier,
        String sessionFingerprint,
        String actorHash,
        BlockReason triggerReason,
        String sanitizedPath,
        int distinctResourcesAccessed,
        String matchedRule,
        boolean sessionRevoked
) {
}
