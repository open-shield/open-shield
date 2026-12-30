package io.openshield.core.controlplane;

/**
 * Actionable Runtime Attack Surface &amp; Security Configuration Gap detected automatically by OpenShield.
 *
 * @param id            Stable finding identifier (e.g. {@code dlp-uncovered-invoice})
 * @param severity      Risk severity ({@link Severity#HIGH}, {@link Severity#MEDIUM}, {@link Severity#LOW})
 * @param category      Domain category ({@code DLP}, {@code BOLA}, {@code QUOTA}, {@code CSRF}, {@code MODE}, {@code AI})
 * @param title         Short human-readable summary of the gap
 * @param affectedRoute Affected HTTP route pattern (e.g. {@code POST /api/v1/public/consents/{token}/otp}) or {@code global}
 * @param remediation   Copy-pasteable configuration or code fix
 */
public record SecurityGapFinding(
        String id,
        Severity severity,
        String category,
        String title,
        String affectedRoute,
        String remediation
) {
    public enum Severity {
        HIGH,
        MEDIUM,
        LOW
    }
}
