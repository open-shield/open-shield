package io.openshield.core.bola;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Ring 2B — Actor-Bound Cryptographic Opaque Resource Handles ({@code oid1.<b64id>.<mac>}).
 * <p>
 * Eliminates sequential/guessable IDOR structurally in O(1) without database lookups:
 * each handle is HMAC-SHA256 bound to {@code (actorId, resourceType, resourceId)}, so even if
 * User B steals or guesses User A's handle, verification fails mathematically under User B's session.
 */
public final class OpaqueIdSigner {

    private static final String PREFIX = "oid1";
    private final byte[] hmacSecretBytes;

    public OpaqueIdSigner(String secretSeed) {
        if (secretSeed != null && !secretSeed.isBlank()) {
            this.hmacSecretBytes = secretSeed.trim().getBytes(StandardCharsets.UTF_8);
        } else {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            this.hmacSecretBytes = random;
        }
    }

    /**
     * Signs a resource identifier bound to a specific authenticated {@code actorId} and {@code resourceType}.
     */
    public String sign(String actorId, String resourceType, String resourceId) {
        if (actorId == null || actorId.isBlank() || resourceId == null || resourceId.isBlank()) {
            throw new IllegalArgumentException("actorId and resourceId must be non-blank");
        }
        String normalizedType = (resourceType == null || resourceType.isBlank()) ? "resource" : resourceType.trim();
        String encodedId = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(resourceId.trim().getBytes(StandardCharsets.UTF_8));
        String macHex = computeMacPrefix32(actorId.trim(), normalizedType, resourceId.trim());
        return PREFIX + "." + encodedId + "." + macHex;
    }

    /**
     * Verifies an opaque handle against the caller's {@code actorId} and expected {@code resourceType}.
     * Returns the decoded original {@code resourceId} only if the constant-time HMAC signature matches.
     */
    public Optional<String> verifyAndDecode(String actorId, String resourceType, String opaqueHandle) {
        if (actorId == null || actorId.isBlank() || opaqueHandle == null || opaqueHandle.isBlank()) {
            return Optional.empty();
        }
        String[] parts = opaqueHandle.trim().split("\\.");
        if (parts.length != 3 || !PREFIX.equals(parts[0]) || parts[1].isEmpty() || parts[2].length() != 32) {
            return Optional.empty();
        }
        final String decodedId;
        try {
            decodedId = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (decodedId.isBlank()) {
            return Optional.empty();
        }
        String normalizedType = (resourceType == null || resourceType.isBlank()) ? "resource" : resourceType.trim();
        String expectedMac = computeMacPrefix32(actorId.trim(), normalizedType, decodedId);
        boolean matches = MessageDigest.isEqual(
                expectedMac.getBytes(StandardCharsets.UTF_8),
                parts[2].toLowerCase().getBytes(StandardCharsets.UTF_8)
        );
        return matches ? Optional.of(decodedId) : Optional.empty();
    }

    private String computeMacPrefix32(String actorId, String resourceType, String resourceId) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecretBytes, "HmacSHA256"));
            String canonical = actorId + "|" + resourceType + "|" + resourceId;
            byte[] full = mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(full, 0, 16);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
