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

    private static final String FLEET_SEED_DOMAIN = "openshield-fleet-privacy-v1:";

    private volatile String instanceSeed;
    private final boolean explicitSeedConfigured;
    private final Clock clock;

    public PrivacyIpHasher(String configuredSeed, Clock clock) {
        if (configuredSeed != null && !configuredSeed.isBlank()) {
            this.instanceSeed = configuredSeed.trim();
            this.explicitSeedConfigured = true;
        } else {
            byte[] randomBytes = new byte[16];
            new SecureRandom().nextBytes(randomBytes);
            this.instanceSeed = HexFormat.of().formatHex(randomBytes);
            this.explicitSeedConfigured = false;
        }
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
    }

    /**
     * Derives a deterministic 128-bit Zero-PII fleet privacy seed from a project's HMAC sync secret
     * so all replicas of the same service compute consistent daily {@code act_<16hex>} hashes
     * without ever transmitting or persisting raw client IPs.
     */
    public static String deriveFleetPrivacySeed(String hmacSecret) {
        if (hmacSecret == null || hmacSecret.isBlank()) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest((FLEET_SEED_DOMAIN + hmacSecret.trim()).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm must be available in Java runtime", e);
        }
    }

    /**
     * Adopts a deterministic fleet seed only when no explicit {@code privacySaltSeed} was configured.
     */
    public boolean adoptFleetSeedIfUnconfigured(String derivedSeed) {
        if (explicitSeedConfigured || derivedSeed == null || derivedSeed.isBlank()) {
            return false;
        }
        this.instanceSeed = derivedSeed.trim();
        return true;
    }

    public String anonymize(String rawActor) {
        return anonymizeForDate(rawActor, LocalDate.now(clock.withZone(ZoneOffset.UTC)));
    }

    /**
     * Computes yesterday's UTC pseudonymized actor hash solely for matching active Sentinel
     * quarantines across the 00:00 UTC daily salt rollover boundary. Never emitted in telemetry.
     */
    public String anonymizeForPreviousUtcDay(String rawActor) {
        return anonymizeForDate(rawActor, LocalDate.now(clock.withZone(ZoneOffset.UTC)).minusDays(1));
    }

    private String anonymizeForDate(String rawActor, LocalDate utcDay) {
        if (rawActor == null || rawActor.isBlank()) {
            return "act_unknown";
        }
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
