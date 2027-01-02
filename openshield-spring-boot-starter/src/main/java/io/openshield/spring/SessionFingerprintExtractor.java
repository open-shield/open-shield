package io.openshield.spring;

import io.openshield.core.privacy.PrivacyIpHasher;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Computes a non-reversible 128-bit SHA-256 fingerprint ({@code sfp_<32hex>}) of an incoming
 * {@code Authorization: Bearer <token>} so compromised tokens can be fenced in sub-millisecond RAM
 * without ever storing raw credentials.
 */
final class SessionFingerprintExtractor {

    private static final int MAX_BEARER_HEADER_LENGTH = 8192;

    private SessionFingerprintExtractor() {
    }

    static String extractBearerFingerprint(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String auth = request.getHeader("Authorization");
        if (auth == null || auth.length() < 16 || auth.length() > MAX_BEARER_HEADER_LENGTH) {
            return null;
        }
        if (!auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return null;
        }
        return PrivacyIpHasher.fingerprintToken(auth.substring(7));
    }
}
