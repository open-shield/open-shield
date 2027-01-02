package io.openshield.core.controlplane;

import io.openshield.core.privacy.PrivacyIpHasher;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.atomic.LongAdder;

/**
 * Module 5 — Zero-dependency HMAC-SHA256 authenticated client for OpenShield Cloud Control Plane
 * ({@code https://openshield.cloud/api/v1/sync} or self-hosted enterprise control plane).
 * <p>
 * Since {@code v1.2.0}, also verifies optional/enforced HMAC-SHA256 response signatures
 * ({@code X-OpenShield-Response-Timestamp} + {@code X-OpenShield-Response-Signature}) bound to
 * {@code projectId} within a {@code ±300s} replay window.
 */
public final class ControlPlaneSyncClient {

    public static final String HEADER_PROJECT_ID = "X-OpenShield-Project";
    public static final String HEADER_API_KEY = "X-OpenShield-Key";
    public static final String HEADER_TIMESTAMP = "X-OpenShield-Timestamp";
    public static final String HEADER_SIGNATURE = "X-OpenShield-Signature";
    public static final String HEADER_RESPONSE_TIMESTAMP = "X-OpenShield-Response-Timestamp";
    public static final String HEADER_RESPONSE_SIGNATURE = "X-OpenShield-Response-Signature";
    public static final long MAX_RESPONSE_CLOCK_SKEW_SECONDS = 300L;

    public record SyncOutcome(
            boolean configured,
            boolean delivered,
            int httpStatus,
            Instant attemptedAt,
            String responseBody
    ) {
    }

    private final String endpointUrl;
    private final String projectId;
    private final String apiKey;
    private final boolean hasExplicitSecret;
    private final boolean allowInsecureHttp;
    private final boolean requireSignedResponses;
    private final byte[] hmacSecretBytes;
    private final String fleetPrivacySeed;
    private final HttpClient httpClient;
    private final LongAdder syncFailures = new LongAdder();
    private final LongAdder invalidResponseSignatures = new LongAdder();

    public ControlPlaneSyncClient(
            String endpointUrl,
            String projectId,
            String apiKey,
            String hmacSecret
    ) {
        this(endpointUrl, projectId, apiKey, hmacSecret, false, false);
    }

    public ControlPlaneSyncClient(
            String endpointUrl,
            String projectId,
            String apiKey,
            String hmacSecret,
            boolean allowInsecureHttp
    ) {
        this(endpointUrl, projectId, apiKey, hmacSecret, allowInsecureHttp, false);
    }

    public ControlPlaneSyncClient(
            String endpointUrl,
            String projectId,
            String apiKey,
            String hmacSecret,
            boolean allowInsecureHttp,
            boolean requireSignedResponses
    ) {
        this.endpointUrl = (endpointUrl == null) ? "" : endpointUrl.trim();
        this.projectId = (projectId == null || projectId.isBlank()) ? "default-project" : projectId.trim();
        this.apiKey = (apiKey == null) ? "" : apiKey.trim();
        this.hasExplicitSecret = hmacSecret != null && !hmacSecret.isBlank();
        this.allowInsecureHttp = allowInsecureHttp;
        this.requireSignedResponses = requireSignedResponses;
        String cleanSecret = this.hasExplicitSecret ? hmacSecret.trim() : "";
        this.hmacSecretBytes = cleanSecret.getBytes(StandardCharsets.UTF_8);
        this.fleetPrivacySeed = this.hasExplicitSecret ? PrivacyIpHasher.deriveFleetPrivacySeed(cleanSecret) : "";
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(4))
                .build();
    }

    public boolean isConfigured() {
        return hasExplicitSecret && isAllowedSyncUrl(endpointUrl, allowInsecureHttp);
    }

    public boolean requireSignedResponses() {
        return requireSignedResponses;
    }

    static boolean isAllowedSyncUrl(String url, boolean allowInsecureHttp) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        if (url.startsWith("https://")) {
            return true;
        }
        if (!url.startsWith("http://")) {
            return false;
        }
        if (allowInsecureHttp) {
            return true;
        }
        try {
            String host = URI.create(url).getHost();
            if (host == null) {
                return false;
            }
            return "localhost".equalsIgnoreCase(host)
                    || "127.0.0.1".equals(host)
                    || "[::1]".equals(host)
                    || "::1".equals(host);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public String projectId() {
        return projectId;
    }

    public String fleetPrivacySeed() {
        return fleetPrivacySeed;
    }

    public long syncFailures() {
        return syncFailures.sum();
    }

    public long invalidResponseSignatures() {
        return invalidResponseSignatures.sum();
    }

    public void recordInvalidResponseSignature() {
        invalidResponseSignatures.increment();
    }

    public String computeHmacSignature(long epochSeconds, String jsonPayload) {
        if (!hasExplicitSecret) {
            throw new IllegalStateException("Control Plane HMAC secret must be explicitly configured before signing");
        }
        return hmacSha256Hex(Long.toString(epochSeconds) + "." + jsonPayload);
    }

    /**
     * Computes the canonical response signature {@code sha256=<64hex>} over
     * {@code <epochSeconds>.<projectIdLower>.<rawResponseBody>}.
     */
    public String computeResponseHmacSignature(long epochSeconds, String expectedProjectId, String rawResponseBody) {
        if (!hasExplicitSecret) {
            throw new IllegalStateException("Control Plane HMAC secret must be explicitly configured before signing");
        }
        String boundProject = (expectedProjectId == null || expectedProjectId.isBlank())
                ? this.projectId.toLowerCase(Locale.ROOT)
                : expectedProjectId.trim().toLowerCase(Locale.ROOT);
        return hmacSha256Hex(Long.toString(epochSeconds) + "." + boundProject + "." + (rawResponseBody == null ? "" : rawResponseBody));
    }

    /**
     * Verifies {@code X-OpenShield-Response-Timestamp} and {@code X-OpenShield-Response-Signature}
     * in constant time within {@code ±300s}. When both headers are absent and {@link #requireSignedResponses()}
     * is {@code false}, returns {@code true} for backwards compatibility with pre-v1.2.0 servers.
     * When either header is present, strict verification is ALWAYS enforced.
     */
    public boolean verifyResponseSignature(
            String responseTimestampHeader,
            String responseSignatureHeader,
            String rawResponseBody,
            Instant now
    ) {
        boolean hasTs = responseTimestampHeader != null && !responseTimestampHeader.isBlank();
        boolean hasSig = responseSignatureHeader != null && !responseSignatureHeader.isBlank();
        if (!hasTs && !hasSig) {
            if (requireSignedResponses) {
                invalidResponseSignatures.increment();
                return false;
            }
            return true;
        }
        if (!hasTs || !hasSig || !hasExplicitSecret) {
            invalidResponseSignatures.increment();
            return false;
        }
        long respEpoch;
        try {
            respEpoch = Long.parseLong(responseTimestampHeader.trim());
        } catch (NumberFormatException e) {
            invalidResponseSignatures.increment();
            return false;
        }
        Instant checkNow = (now == null) ? Instant.now() : now;
        if (Math.abs(checkNow.getEpochSecond() - respEpoch) > MAX_RESPONSE_CLOCK_SKEW_SECONDS) {
            invalidResponseSignatures.increment();
            return false;
        }
        String expected = computeResponseHmacSignature(respEpoch, this.projectId, rawResponseBody);
        String actual = responseSignatureHeader.trim().toLowerCase(Locale.ROOT);
        boolean valid = MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8)
        );
        if (!valid) {
            invalidResponseSignatures.increment();
        }
        return valid;
    }

    public SyncOutcome pushHeartbeat(String jsonPayload, Instant now) {
        Instant ts = (now == null) ? Instant.now() : now;
        if (!isConfigured()) {
            return new SyncOutcome(false, false, 0, ts, "");
        }
        long epochSec = ts.getEpochSecond();
        String signature = computeHmacSignature(epochSec, jsonPayload);
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(endpointUrl))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header(HEADER_PROJECT_ID, projectId)
                    .header(HEADER_TIMESTAMP, Long.toString(epochSec))
                    .header(HEADER_SIGNATURE, signature)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8));
            if (!apiKey.isEmpty()) {
                builder.header(HEADER_API_KEY, apiKey);
            }
            HttpResponse<String> res = httpClient.send(
                    builder.build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            boolean ok = res.statusCode() >= 200 && res.statusCode() < 300;
            if (!ok) {
                syncFailures.increment();
                return new SyncOutcome(true, false, res.statusCode(), ts, res.body());
            }
            String respTs = res.headers().firstValue(HEADER_RESPONSE_TIMESTAMP).orElse(null);
            String respSig = res.headers().firstValue(HEADER_RESPONSE_SIGNATURE).orElse(null);
            if (!verifyResponseSignature(respTs, respSig, res.body(), ts)) {
                syncFailures.increment();
                return new SyncOutcome(true, false, res.statusCode(), ts, "INVALID_RESPONSE_SIGNATURE");
            }
            return new SyncOutcome(true, true, res.statusCode(), ts, res.body());
        } catch (Exception e) {
            syncFailures.increment();
            return new SyncOutcome(true, false, 0, ts, e.getMessage() != null ? e.getMessage() : "network-error");
        }
    }

    private String hmacSha256Hex(String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecretBytes, "HmacSHA256"));
            byte[] sig = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
            return "sha256=" + HexFormat.of().formatHex(sig);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
