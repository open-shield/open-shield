package io.openshield.spring;

import jakarta.servlet.http.HttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Computes a non-reversible SHA-256 fingerprint of an incoming {@code Authorization: Bearer <token>}
 * so compromised tokens can be fenced in sub-millisecond RAM without ever storing raw credentials.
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
        String rawToken = auth.substring(7).trim();
        if (rawToken.isEmpty()) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return "sfp_" + HexFormat.of().formatHex(hash, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available", e);
        }
    }
}
