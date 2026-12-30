package io.openshield.core.telemetry;

/**
 * Pluggable callback invoked when OpenShield detects a compromised user session.
 * <p>
 * Host SaaS applications implement this bean to:
 * <ol>
 *   <li>Force global session sign-out on their Identity Provider (e.g. Supabase Auth Admin, Auth0, Cognito)</li>
 *   <li>Send an immediate security alert email/push notification to BOTH the affected user (e.g. Doctor)
 *       and the platform security administrator.</li>
 * </ol>
 */
@FunctionalInterface
public interface CompromisedSessionHandler {

    CompromisedSessionHandler NO_OP = event -> {
    };

    void onSessionCompromised(CompromisedSessionEvent event);
}
