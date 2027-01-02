package io.openshield.core.controlplane;

import io.openshield.core.privacy.PrivacyIpHasher;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Module 5 — Zero-dependency HMAC-SHA256 authenticated client for OpenShield Cloud Control Plane
 * ({@code https://cloud.openshield.io/api/v1/sync} or self-hosted enterprise control plane).
 */
public final class ControlPlaneSyncClient {

    public static final String HEADER_PROJECT_ID = "X-OpenShield-Project";
    public static final String HEADER_API_KEY = "X-OpenShield-Key";
    public static final String HEADER_TIMESTAMP = "X-OpenShield-Timestamp";
    public static final String HEADER_SIGNATURE = "X-OpenShield-Signature";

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
    private final byte[] hmacSecretBytes;
    private final String fleetPrivacySeed;
    private final HttpClient httpClient;

    public ControlPlaneSyncClient(
            String endpointUrl,
            String projectId,
            String apiKey,
            String hmacSecret
    ) {
        this(endpointUrl, projectId, apiKey, hmacSecret, false);
    }

    public ControlPlaneSyncClient(
            String endpointUrl,
            String projectId,
            String apiKey,
            String hmacSecret,
            boolean allowInsecureHttp
    ) {
        this.endpointUrl = (endpointUrl == null) ? "" : endpointUrl.trim();
        this.projectId = (projectId == null || projectId.isBlank()) ? "default-project" : projectId.trim();
        this.apiKey = (apiKey == null) ? "" : apiKey.trim();
        this.hasExplicitSecret = hmacSecret != null && !hmacSecret.isBlank();
        this.allowInsecureHttp = allowInsecureHttp;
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

    public String computeHmacSignature(long epochSeconds, String jsonPayload) {
        if (!hasExplicitSecret) {
            throw new IllegalStateException("Control Plane HMAC secret must be explicitly configured before signing");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecretBytes, "HmacSHA256"));
            mac.update(Long.toString(epochSeconds).getBytes(StandardCharsets.UTF_8));
            mac.update((byte) '.');
            byte[] sig = mac.doFinal(jsonPayload.getBytes(StandardCharsets.UTF_8));
            return "sha256=" + HexFormat.of().formatHex(sig);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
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
            return new SyncOutcome(true, ok, res.statusCode(), ts, res.body());
        } catch (Exception e) {
            return new SyncOutcome(true, false, 0, ts, e.getMessage() != null ? e.getMessage() : "network-error");
        }
    }
}
