package io.openshield.core.controlplane;

import io.openshield.core.ResourceExtractionRule;
import io.openshield.core.RouteQuotaRule;
import io.openshield.core.ShieldConfig;
import io.openshield.core.ShieldMode;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Module 5B — Runtime Attack Surface &amp; Security Gap Advisor (ASPM).
 * <p>
 * Cross-references live application endpoints (discovered automatically via Spring MVC or registered
 * in Next.js) against the active OpenShield runtime configuration to surface unprotected sensitive
 * entities, unthrottled public mutations, disabled BOLA/CSRF guards, and unmetered AI routes.
 */
public final class AttackSurfaceAdvisor {

    public record DiscoveredEndpoint(String method, String pathPattern) {
    }

    private static final String SAMPLE_UUID = "11111111-2222-3333-4444-555555555555";
    private static final Pattern PATH_VAR_PATTERN = Pattern.compile("\\{[^}]+\\}");

    private static final Set<String> SENSITIVE_ENTITY_SEGMENTS = Set.of(
            "patient", "patients",
            "invoice", "invoices",
            "file", "files",
            "document", "documents", "admin-documents",
            "email", "emails",
            "visit", "visits",
            "order", "orders",
            "record", "records",
            "customer", "customers",
            "account", "accounts",
            "payment", "payments",
            "contract", "contracts",
            "prescription", "prescriptions",
            "consent", "consents",
            "report", "reports",
            "clinic", "clinics"
    );

    private static final List<String> PUBLIC_MUTATION_MARKERS = List.of(
            "/public/", "/booking/", "/onboarding/", "/subscriptions/",
            "/register", "/contact", "/lead"
    );

    private AttackSurfaceAdvisor() {
    }

    public static List<SecurityGapFinding> analyze(
            ShieldConfig config,
            ShieldMode activeMode,
            boolean bolaEnabled,
            boolean hasOwnershipResolver,
            boolean blockCrossSiteMutations,
            long aiGlobalDailyLimitMicros,
            List<DiscoveredEndpoint> endpoints
    ) {
        List<SecurityGapFinding> findings = new ArrayList<>();
        if (config == null) {
            return findings;
        }

        // 1. Enforcement mode check
        if (activeMode == ShieldMode.OBSERVE) {
            findings.add(new SecurityGapFinding(
                    "shield-mode-observe",
                    SecurityGapFinding.Severity.HIGH,
                    "MODE",
                    "OpenShield is running in OBSERVE mode (threats are logged but not blocked)",
                    "global",
                    "Set openshield.mode=enforce or switch live from OpenShield Cloud Console."
            ));
        }

        // 2. BOLA / IDOR Runtime Armor check
        if (!bolaEnabled) {
            findings.add(new SecurityGapFinding(
                    "bola-detector-disabled",
                    SecurityGapFinding.Severity.HIGH,
                    "BOLA",
                    "Ring 2B BOLA/IDOR behavioral probe detector is disabled",
                    "global",
                    "Enable openshield.bola.enabled=true to revoke sessions after repeated 403/404 ID probes."
            ));
        } else if (!hasOwnershipResolver) {
            findings.add(new SecurityGapFinding(
                    "bola-no-ownership-resolver",
                    SecurityGapFinding.Severity.LOW,
                    "BOLA",
                    "Zero-code BOLA probe detector is active; optional ResourceOwnershipResolver bean not registered",
                    "global",
                    "Register a ResourceOwnershipResolver bean to unlock pre-controller @ShieldOwnedResource checks."
            ));
        }

        // 3. Cross-site mutation CSRF armor check
        if (!blockCrossSiteMutations) {
            findings.add(new SecurityGapFinding(
                    "csrf-sec-fetch-site-disabled",
                    SecurityGapFinding.Severity.MEDIUM,
                    "CSRF",
                    "W3C Sec-Fetch-Site cross-site mutation guard is disabled",
                    "global",
                    "Set openshield.browser.block-cross-site-mutations=true and list trusted frontend origins in allowed-cross-site-origins."
            ));
        }

        if (endpoints == null || endpoints.isEmpty()) {
            return List.copyOf(findings);
        }

        // 4. Inspect discovered routes for DLP gaps, unthrottled public mutations, and unmetered AI routes
        List<ResourceExtractionRule> dlpRules = config.resourceExtractionRules() != null
                ? config.resourceExtractionRules()
                : List.of();
        List<RouteQuotaRule> quotaRules = config.routeQuotaRules() != null
                ? config.routeQuotaRules()
                : List.of();

        Set<String> reportedDlpPatterns = new LinkedHashSet<>();
        Set<String> reportedPublicPrefixes = new LinkedHashSet<>();
        boolean hasAiRoute = false;
        int dlpFindingsCount = 0;
        int quotaFindingsCount = 0;

        for (DiscoveredEndpoint ep : endpoints) {
            if (ep == null || ep.pathPattern() == null || ep.pathPattern().isBlank()) {
                continue;
            }
            String method = (ep.method() == null || ep.method().isBlank())
                    ? "GET"
                    : ep.method().trim().toUpperCase(Locale.ROOT);
            String pattern = ep.pathPattern().trim();
            String lowerPath = pattern.toLowerCase(Locale.ROOT);

            if (lowerPath.contains("/ai/") || lowerPath.contains("/llm/")) {
                hasAiRoute = true;
            }

            // Skip admin/internal/actuator/error/sync/webhook routes from DLP & public-mutation checks
            if (lowerPath.startsWith("/error")
                    || lowerPath.startsWith("/actuator")
                    || lowerPath.startsWith("/api/v1/admin/")
                    || lowerPath.startsWith("/api/sync/")
                    || lowerPath.contains("/webhooks/")) {
                continue;
            }

            // 4A. Sensitive entity with path variable not covered by DLP exfiltration patterns (skip unauthenticated /public/ routes)
            if (dlpFindingsCount < 8 && !lowerPath.contains("/public/") && pattern.contains("{") && isSensitiveEntityPath(lowerPath)) {
                String normalizedRouteKey = collapseToEntityRoute(pattern);
                if (!reportedDlpPatterns.contains(normalizedRouteKey)) {
                    String samplePath = PATH_VAR_PATTERN.matcher(pattern).replaceAll(SAMPLE_UUID);
                    boolean coveredByDlp = false;
                    for (ResourceExtractionRule rule : dlpRules) {
                        if (rule.extractResourceKey(samplePath) != null) {
                            coveredByDlp = true;
                            break;
                        }
                    }
                    if (!coveredByDlp) {
                        reportedDlpPatterns.add(normalizedRouteKey);
                        dlpFindingsCount++;
                        String suggestedRegex = "^" + PATH_VAR_PATTERN.matcher(normalizedRouteKey)
                                .replaceAll("([^/?]+)") + "(?:/|$)";
                        findings.add(new SecurityGapFinding(
                                "dlp-uncovered-" + dlpFindingsCount,
                                SecurityGapFinding.Severity.HIGH,
                                "DLP",
                                "Sensitive entity endpoint is not covered by Anti-Exfiltration DLP patterns",
                                method + " " + normalizedRouteKey,
                                "Add to openshield.exfiltration.patterns: path-regex: \"" + suggestedRegex + "\""
                        ));
                    }
                }
            }

            // 4B. Public mutation (POST/PUT/DELETE) without a dedicated Token-Bucket route quota
            boolean isMutation = "POST".equals(method) || "PUT".equals(method) || "DELETE".equals(method);
            if (quotaFindingsCount < 6 && isMutation && isPublicMutationPath(lowerPath)
                    && !lowerPath.contains("/form-token")) {
                String prefix = extractQuotaPrefix(pattern);
                if (!reportedPublicPrefixes.contains(prefix)) {
                    String samplePath = PATH_VAR_PATTERN.matcher(pattern).replaceAll("sample-token");
                    boolean hasDedicatedQuota = false;
                    for (RouteQuotaRule qRule : quotaRules) {
                        if (qRule.matches(method, samplePath)) {
                            hasDedicatedQuota = true;
                            break;
                        }
                    }
                    if (!hasDedicatedQuota) {
                        reportedPublicPrefixes.add(prefix);
                        quotaFindingsCount++;
                        findings.add(new SecurityGapFinding(
                                "public-quota-missing-" + quotaFindingsCount,
                                SecurityGapFinding.Severity.MEDIUM,
                                "QUOTA",
                                "Public mutation endpoint relies only on generic anonymous quota",
                                method + " " + prefix,
                                "Add a dedicated rule under openshield.quotas.routes for path-prefix: " + prefix + " (cost: 15)."
                        ));
                    }
                }
            }
        }

        // 5. AI endpoints discovered without bounded daily kill-switch
        if (hasAiRoute && (aiGlobalDailyLimitMicros <= 0L || aiGlobalDailyLimitMicros > 500_000_000L)) {
            findings.add(new SecurityGapFinding(
                    "ai-budget-unbounded",
                    SecurityGapFinding.Severity.MEDIUM,
                    "AI",
                    "AI/LLM endpoints detected without a strict daily Denial-of-Wallet kill-switch",
                    "/api/v1/**/ai/**",
                    "Configure openshield.ai.max-global-daily-micros (e.g. 15000000 for 15 EUR/day)."
            ));
        }

        return List.copyOf(findings);
    }

    private static boolean isSensitiveEntityPath(String lowerPath) {
        String[] parts = lowerPath.split("/");
        for (String part : parts) {
            if (!part.isEmpty() && !part.startsWith("{") && SENSITIVE_ENTITY_SEGMENTS.contains(part)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPublicMutationPath(String lowerPath) {
        for (String marker : PUBLIC_MUTATION_MARKERS) {
            if (lowerPath.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private static String collapseToEntityRoute(String pattern) {
        int braceEnd = pattern.indexOf('}');
        if (braceEnd > 0) {
            return pattern.substring(0, braceEnd + 1);
        }
        return pattern;
    }

    private static String extractQuotaPrefix(String pattern) {
        int braceIdx = pattern.indexOf('{');
        if (braceIdx > 1) {
            return pattern.substring(0, braceIdx);
        }
        return pattern;
    }
}
