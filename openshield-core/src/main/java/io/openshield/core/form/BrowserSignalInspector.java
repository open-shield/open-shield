package io.openshield.core.form;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Module 3 — W3C Fetch-Metadata CSRF Guard &amp; Offensive Scanner User-Agent Detector.
 * <ul>
 *   <li>Uses browser-enforced {@code Sec-Fetch-Site: cross-site} headers to block unauthorized
 *       cross-origin state-mutating requests (Zero-Token CSRF defense).</li>
 *   <li>Detects known offensive vulnerability scanner signatures ({@code sqlmap}, {@code nikto},
 *       {@code nuclei}, {@code zgrab}, {@code masscan}, {@code dirbuster}, {@code gobuster}).</li>
 * </ul>
 */
public final class BrowserSignalInspector {

    public static final List<String> DEFAULT_OFFENSIVE_SCANNER_SIGNATURES = List.of(
            "sqlmap",
            "nikto",
            "nuclei",
            "zgrab",
            "masscan",
            "dirbuster",
            "gobuster",
            "wfuzz",
            "acunetix",
            "nessus",
            "havij"
    );

    private static final Set<String> MUTATING_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    private final Set<String> allowedOriginsLower;
    private final List<String> scannerSignaturesLower;

    public BrowserSignalInspector(Set<String> allowedCrossSiteOrigins, List<String> scannerSignatures) {
        this.allowedOriginsLower = (allowedCrossSiteOrigins == null)
                ? Set.of()
                : allowedCrossSiteOrigins.stream()
                        .filter(o -> o != null && !o.isBlank())
                        .map(o -> o.trim().toLowerCase(Locale.ROOT))
                        .collect(Collectors.toUnmodifiableSet());
        List<String> sigs = (scannerSignatures == null || scannerSignatures.isEmpty())
                ? DEFAULT_OFFENSIVE_SCANNER_SIGNATURES
                : scannerSignatures;
        this.scannerSignaturesLower = sigs.stream()
                .map(s -> s.toLowerCase(Locale.ROOT))
                .toList();
    }

    public boolean isOffensiveScannerUserAgent(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return false;
        }
        String lower = userAgent.toLowerCase(Locale.ROOT);
        for (String sig : scannerSignaturesLower) {
            if (lower.contains(sig)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} when a browser explicitly reports {@code Sec-Fetch-Site: cross-site}
     * on a mutating HTTP method and the {@code Origin} is not in {@code allowedCrossSiteOrigins}.
     */
    public boolean isDisallowedCrossSiteMutation(
            String httpMethod,
            String secFetchSiteHeader,
            String originHeader
    ) {
        if (httpMethod == null || !MUTATING_METHODS.contains(httpMethod.trim().toUpperCase(Locale.ROOT))) {
            return false;
        }
        if (secFetchSiteHeader == null || !"cross-site".equalsIgnoreCase(secFetchSiteHeader.trim())) {
            return false;
        }
        if (originHeader != null && allowedOriginsLower.contains(originHeader.trim().toLowerCase(Locale.ROOT))) {
            return false;
        }
        return true;
    }
}
