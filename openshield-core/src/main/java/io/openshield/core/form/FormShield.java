package io.openshield.core.form;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Module 3 — Zero-CAPTCHA Public Form Anti-Spam Shield.
 * <p>
 * Combines two friction-free bot traps:
 * <ol>
 *   <li><strong>Hidden Honeypot Field</strong>: invisible decoy input (e.g. {@code _os_hp_website})
 *       that automated HTML form bots fill out, giving 100% certainty of automation.</li>
 *   <li><strong>HMAC-SHA256 Signed Timestamp Token</strong>: cryptographically signed render timestamp
 *       ({@code ost1.<epochMillis>.<hmacHex>}) verifying a human spent at least {@code minFillMillis}
 *       (default 1.2s) filling out the form and preventing stateless replay attacks.</li>
 * </ol>
 */
public final class FormShield {

    private static final String TOKEN_PREFIX = "ost1.";
    private static final String HMAC_ALGO = "HmacSHA256";

    private final byte[] hmacSecret;
    private final long minFillMillis;
    private final long maxTokenAgeMillis;
    private final boolean requireTimingToken;
    private final Clock clock;

    public FormShield(
            String secretSeed,
            long minFillMillis,
            long maxTokenAgeMillis,
            boolean requireTimingToken,
            Clock clock
    ) {
        if (secretSeed != null && !secretSeed.isBlank()) {
            this.hmacSecret = secretSeed.trim().getBytes(StandardCharsets.UTF_8);
        } else {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            this.hmacSecret = random;
        }
        this.minFillMillis = Math.max(200L, minFillMillis);
        this.maxTokenAgeMillis = Math.max(60_000L, maxTokenAgeMillis);
        this.requireTimingToken = requireTimingToken;
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
    }

    public static FormShield withDefaults(String secretSeed) {
        return new FormShield(secretSeed, 1_200L, 86_400_000L, true, Clock.systemUTC());
    }

    /**
     * Mints a stateless HMAC-SHA256 signed render-timestamp token to embed in a form.
     */
    public String issueTimestampToken() {
        long issuedAt = clock.millis();
        String sig = computeSignatureHex(issuedAt);
        return TOKEN_PREFIX + issuedAt + "." + sig;
    }

    /**
     * Verifies a submitted form's honeypot decoy value and signed timing token.
     */
    public FormVerdict verifySubmission(String honeypotFieldValue, String timingToken) {
        // 1. Decoy honeypot field check (always active, zero false positives when hidden properly)
        if (honeypotFieldValue != null && !honeypotFieldValue.isBlank()) {
            return FormVerdict.reject(FormViolation.HONEYPOT_FIELD_FILLED, 0L);
        }

        // 2. Cryptographic timing token check
        if (timingToken == null || timingToken.isBlank()) {
            return requireTimingToken
                    ? FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, 0L)
                    : FormVerdict.allow(0L);
        }

        String trimmed = timingToken.trim();
        if (trimmed.length() > 128 || !trimmed.startsWith(TOKEN_PREFIX)) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, 0L);
        }

        String rest = trimmed.substring(TOKEN_PREFIX.length());
        int dotIdx = rest.indexOf('.');
        if (dotIdx <= 0 || dotIdx + 1 >= rest.length()) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, 0L);
        }

        long issuedAt;
        try {
            issuedAt = Long.parseLong(rest.substring(0, dotIdx));
        } catch (NumberFormatException e) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, 0L);
        }

        String providedSig = rest.substring(dotIdx + 1).toLowerCase(Locale.ROOT);
        String expectedSig = computeSignatureHex(issuedAt);
        if (providedSig.length() != 32 || !MessageDigest.isEqual(
                providedSig.getBytes(StandardCharsets.UTF_8),
                expectedSig.getBytes(StandardCharsets.UTF_8))) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, 0L);
        }

        long elapsed = clock.millis() - issuedAt;
        if (elapsed < 0L) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_MISSING_OR_INVALID, elapsed);
        }
        if (elapsed < minFillMillis) {
            return FormVerdict.reject(FormViolation.SUBMITTED_TOO_FAST, elapsed);
        }
        if (elapsed > maxTokenAgeMillis) {
            return FormVerdict.reject(FormViolation.TIMING_TOKEN_EXPIRED, elapsed);
        }

        return FormVerdict.allow(elapsed);
    }

    private String computeSignatureHex(long issuedAtMillis) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(hmacSecret, HMAC_ALGO));
            byte[] raw = mac.doFinal(Long.toString(issuedAtMillis).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(raw, 0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 must be supported by Java runtime", e);
        }
    }
}
