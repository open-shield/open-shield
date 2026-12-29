package io.openshield.spring;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Extracts the caller's IP address using an explicit anti-spoofing strategy.
 * <p>
 * Never trusts the <em>first</em> entry of {@code X-Forwarded-For}, which an attacker
 * can trivially forge via {@code curl -H "X-Forwarded-For: 1.2.3.4"}.
 */
public class TrustedClientIpResolver {

    private final IpResolutionStrategy strategy;

    public TrustedClientIpResolver(IpResolutionStrategy strategy) {
        this.strategy = (strategy == null) ? IpResolutionStrategy.RIGHTMOST_FORWARDED_FOR : strategy;
    }

    public String resolve(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }

        if (strategy == IpResolutionStrategy.CLOUDFLARE) {
            String cfIp = sanitizeIpToken(request.getHeader("CF-Connecting-IP"));
            if (cfIp != null) {
                return cfIp;
            }
        }

        if (strategy == IpResolutionStrategy.RIGHTMOST_FORWARDED_FOR
                || strategy == IpResolutionStrategy.CLOUDFLARE) {
            String xff = request.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                String[] hops = xff.split(",");
                for (int i = hops.length - 1; i >= 0; i--) {
                    String candidate = sanitizeIpToken(hops[i]);
                    if (candidate != null) {
                        return candidate;
                    }
                }
            }
        }

        String remote = sanitizeIpToken(request.getRemoteAddr());
        return (remote != null) ? remote : "unknown";
    }

    private static String sanitizeIpToken(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.length() > 64) {
            return null;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean valid = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F')
                    || c == '.'
                    || c == ':'
                    || c == '['
                    || c == ']';
            if (!valid) {
                return null;
            }
        }
        return trimmed;
    }
}
