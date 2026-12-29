package io.openshield.core.privacy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.HexFormat;

/**
 * GDPR-by-design actor anonymizer.
 * <p>
 * Hashes raw IP addresses with SHA-256 and a daily rotating UTC salt so security logs
 * and cloud dashboards can correlate repeat attacks within a day without storing
 * raw personal IP addresses.
 */
public final class PrivacyIpHasher {

    private final String instanceSeed;
    private final Clock clock;

    public PrivacyIpHasher(String configuredSeed, Clock clock) {
        if (configuredSeed != null && !configuredSeed.isBlank()) {
            this.instanceSeed = configuredSeed.trim();
        } else {
            byte[] randomBytes = new byte[16];
            new SecureRandom().nextBytes(randomBytes);
            this.instanceSeed = HexFormat.of().formatHex(randomBytes);
        }
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
    }

    public String anonymize(String rawActor) {
        if (rawActor == null || rawActor.isBlank()) {
            return "act_unknown";
        }
        LocalDate utcDay = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        String material = instanceSeed + ":" + utcDay + ":" + rawActor.trim();
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(material.getBytes(StandardCharsets.UTF_8));
            return "act_" + HexFormat.of().formatHex(hash, 0, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm must be available in Java runtime", e);
        }
    }
}
