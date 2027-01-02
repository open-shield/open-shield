package io.openshield.core.controlplane;

import io.openshield.core.ShieldMode;
import io.openshield.core.privacy.ClientIpResolver;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Module 5 — Desired Fleet Policy returned by OpenShield Cloud Control Plane
 * ({@code POST /api/v1/sync}) to synchronize runtime mode, Under-Attack Lockdown,
 * IP allowlists, manual IP quarantines, and GDPR actor-hash pardons across all instances.
 */
public record RemoteFleetPolicy(
        long policyVersion,
        ShieldMode mode,
        Boolean underAttackLockdown,
        List<String> allowlistedIps,
        List<QuarantineDirective> quarantinedIps,
        List<String> pardonedActorHashes,
        List<ActorHashQuarantineDirective> quarantinedActorHashes,
        List<TemporaryRouteRuleDirective> temporaryRouteRules,
        Integer recommendedSyncSeconds,
        String projectId
) {
    private static final int MAX_SYNC_RESPONSE_CHARS = 65_536;
    private static final int MAX_REMOTE_ACTOR_HASH_QUARANTINES = 256;
    private static final int MAX_REMOTE_ROUTE_RULES = 32;

    public RemoteFleetPolicy(
            long policyVersion,
            ShieldMode mode,
            Boolean underAttackLockdown,
            List<String> allowlistedIps,
            List<QuarantineDirective> quarantinedIps,
            List<String> pardonedActorHashes
    ) {
        this(
                policyVersion,
                mode,
                underAttackLockdown,
                allowlistedIps,
                quarantinedIps,
                pardonedActorHashes,
                null,
                null,
                null,
                null
        );
    }

    public RemoteFleetPolicy(
            long policyVersion,
            ShieldMode mode,
            Boolean underAttackLockdown,
            List<String> allowlistedIps,
            List<QuarantineDirective> quarantinedIps,
            List<String> pardonedActorHashes,
            List<ActorHashQuarantineDirective> quarantinedActorHashes,
            List<TemporaryRouteRuleDirective> temporaryRouteRules,
            Integer recommendedSyncSeconds
    ) {
        this(
                policyVersion,
                mode,
                underAttackLockdown,
                allowlistedIps,
                quarantinedIps,
                pardonedActorHashes,
                quarantinedActorHashes,
                temporaryRouteRules,
                recommendedSyncSeconds,
                null
        );
    }

    public record QuarantineDirective(
            String ip,
            long banSeconds,
            String reason
    ) {
    }

    public record ActorHashQuarantineDirective(
            String actorHash,
            long banSeconds,
            Long expiresAtEpochSeconds,
            String reason
    ) {
    }

    public record TemporaryRouteRuleDirective(
            String id,
            String method,
            String pathPrefix,
            int maxRequests,
            int windowSeconds,
            Long expiresAtEpochSeconds,
            String reason
    ) {
    }

    /**
     * Zero-dependency RFC 8259 parser for OpenShield Cloud {@code /api/v1/sync} responses.
     * Returns {@code null} if the payload is empty, malformed, oversized, or carries no {@code desiredPolicy}.
     */
    @SuppressWarnings("unchecked")
    public static RemoteFleetPolicy parseFromSyncResponse(String responseJson) {
        if (responseJson == null || responseJson.isBlank() || responseJson.length() > MAX_SYNC_RESPONSE_CHARS) {
            return null;
        }
        try {
            Object parsed = new MiniJsonParser(responseJson).parseRoot();
            if (!(parsed instanceof Map<?, ?> root)) {
                return null;
            }
            long version = asLong(root.get("policyVersion"), 0L);
            String responseProjectId = (root.get("projectId") instanceof String pid && !pid.isBlank())
                    ? pid.trim()
                    : null;
            Object desiredObj = root.get("desiredPolicy");
            Map<String, Object> policyMap = (desiredObj instanceof Map<?, ?> m)
                    ? (Map<String, Object>) m
                    : null;
            if (policyMap == null) {
                return null;
            }

            ShieldMode mode = null;
            Object rawMode = policyMap.get("mode");
            if (rawMode instanceof String modeStr && !modeStr.isBlank()) {
                String upper = modeStr.trim().toUpperCase(Locale.ROOT);
                if ("ENFORCE".equals(upper)) {
                    mode = ShieldMode.ENFORCE;
                } else if ("OBSERVE".equals(upper)) {
                    mode = ShieldMode.OBSERVE;
                }
            }

            Boolean lockdown = (policyMap.get("underAttackLockdown") instanceof Boolean b) ? b : null;

            List<String> allowlist = null;
            if (policyMap.get("allowlistedIps") instanceof List<?> rawAllow) {
                allowlist = new ArrayList<>(rawAllow.size());
                for (Object item : rawAllow) {
                    if (item instanceof String ip && !ip.isBlank()) {
                        String normalized = ClientIpResolver.normalizeIpLiteral(ip);
                        if (normalized != null) {
                            allowlist.add(normalized);
                        }
                    }
                }
            }

            List<QuarantineDirective> quarantines = new ArrayList<>();
            if (policyMap.get("quarantinedIps") instanceof List<?> rawQuar) {
                for (Object item : rawQuar) {
                    if (item instanceof Map<?, ?> qm) {
                        Object ipObj = qm.get("ip");
                        if (ipObj instanceof String ip && !ip.isBlank()) {
                            String normalized = ClientIpResolver.normalizeIpLiteral(ip);
                            if (normalized == null) {
                                continue;
                            }
                            long banSec = Math.max(60L, asLong(qm.get("banSeconds"), 3600L));
                            String reason = (qm.get("reason") instanceof String r && !r.isBlank())
                                    ? r.trim()
                                    : "cloud-fleet-policy";
                            quarantines.add(new QuarantineDirective(normalized, banSec, reason));
                        }
                    }
                }
            }

            List<String> pardons = new ArrayList<>();
            if (policyMap.get("pardonedActorHashes") instanceof List<?> rawPardons) {
                for (Object item : rawPardons) {
                    if (item instanceof String hash && !hash.isBlank()) {
                        pardons.add(hash.trim());
                    }
                }
            }

            List<ActorHashQuarantineDirective> actorHashQuarantines = null;
            if (policyMap.containsKey("quarantinedActorHashes")
                    && policyMap.get("quarantinedActorHashes") instanceof List<?> rawActorQuar) {
                actorHashQuarantines = new ArrayList<>();
                for (Object item : rawActorQuar) {
                    if (actorHashQuarantines.size() >= MAX_REMOTE_ACTOR_HASH_QUARANTINES) {
                        break;
                    }
                    if (item instanceof Map<?, ?> qm && qm.get("actorHash") instanceof String rawHash) {
                        String hash = rawHash.trim().toLowerCase(Locale.ROOT);
                        if (isValidActorHash(hash)) {
                            long banSec = Math.max(60L, Math.min(86_400L, asLong(qm.get("banSeconds"), 1800L)));
                            long expEpoch = asLong(qm.get("expiresAtEpochSeconds"), 0L);
                            String reason = (qm.get("reason") instanceof String r && !r.isBlank())
                                    ? r.trim()
                                    : "sentinel-actor-quarantine";
                            actorHashQuarantines.add(new ActorHashQuarantineDirective(
                                    hash,
                                    banSec,
                                    expEpoch > 0L ? expEpoch : null,
                                    reason
                            ));
                        }
                    }
                }
            }

            List<TemporaryRouteRuleDirective> tempRouteRules = null;
            if (policyMap.containsKey("temporaryRouteRules")
                    && policyMap.get("temporaryRouteRules") instanceof List<?> rawRules) {
                tempRouteRules = new ArrayList<>();
                for (Object item : rawRules) {
                    if (tempRouteRules.size() >= MAX_REMOTE_ROUTE_RULES) {
                        break;
                    }
                    if (item instanceof Map<?, ?> rm && rm.get("pathPrefix") instanceof String rawPrefix) {
                        String prefix = rawPrefix.trim();
                        if (!prefix.startsWith("/") || prefix.length() <= 1) {
                            continue;
                        }
                        String id = (rm.get("id") instanceof String rawId && !rawId.isBlank())
                                ? rawId.trim()
                                : "srr_" + (tempRouteRules.size() + 1);
                        String method = (rm.get("method") instanceof String rawMethod && !rawMethod.isBlank())
                                ? rawMethod.trim().toUpperCase(Locale.ROOT)
                                : "*";
                        int maxReq = (int) Math.max(2L, Math.min(100_000L, asLong(rm.get("maxRequests"), 30L)));
                        int winSec = (int) Math.max(10L, Math.min(3_600L, asLong(rm.get("windowSeconds"), 60L)));
                        long expEpoch = asLong(rm.get("expiresAtEpochSeconds"), 0L);
                        String reason = (rm.get("reason") instanceof String r && !r.isBlank())
                                ? r.trim()
                                : "sentinel-route-throttle";
                        tempRouteRules.add(new TemporaryRouteRuleDirective(
                                id,
                                method,
                                prefix,
                                maxReq,
                                winSec,
                                expEpoch > 0L ? expEpoch : null,
                                reason
                        ));
                    }
                }
            }

            Integer recommendedSyncSec = null;
            Object rawRecSync = root.containsKey("recommendedSyncSeconds")
                    ? root.get("recommendedSyncSeconds")
                    : policyMap.get("recommendedSyncSeconds");
            if (rawRecSync != null) {
                long parsedSec = asLong(rawRecSync, 0L);
                if (parsedSec >= 5L && parsedSec <= 120L) {
                    recommendedSyncSec = (int) parsedSec;
                }
            }

            return new RemoteFleetPolicy(
                    version,
                    mode,
                    lockdown,
                    allowlist != null ? List.copyOf(allowlist) : null,
                    List.copyOf(quarantines),
                    List.copyOf(pardons),
                    actorHashQuarantines != null ? List.copyOf(actorHashQuarantines) : null,
                    tempRouteRules != null ? List.copyOf(tempRouteRules) : null,
                    recommendedSyncSec,
                    responseProjectId
            );
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static boolean isValidActorHash(String hash) {
        if (hash == null || hash.length() != 20 || !hash.startsWith("act_")) {
            return false;
        }
        for (int i = 4; i < 20; i++) {
            char c = hash.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static long asLong(Object val, long fallback) {
        if (val instanceof Number n) {
            return n.longValue();
        }
        if (val instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    /**
     * Minimal, bounded RFC 8259 recursive-descent JSON parser (pure Java 21 stdlib).
     */
    private static final class MiniJsonParser {
        private static final int MAX_DEPTH = 16;
        private final String src;
        private int pos = 0;

        MiniJsonParser(String src) {
            this.src = src;
        }

        Object parseRoot() {
            skipWs();
            Object val = parseValue(0);
            skipWs();
            return val;
        }

        private Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("JSON nesting too deep");
            }
            skipWs();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected EOF");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseString();
                case 't', 'f' -> parseBoolean();
                case 'n' -> parseNull();
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected char: " + c);
                }
            };
        }

        private Map<String, Object> parseObject(int depth) {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (pos < src.length()) {
                skipWs();
                String key = parseString();
                skipWs();
                expect(':');
                Object val = parseValue(depth);
                map.put(key, val);
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else {
                    expect('}');
                    return map;
                }
            }
            throw new IllegalArgumentException("Unterminated object");
        }

        private List<Object> parseArray(int depth) {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (pos < src.length()) {
                list.add(parseValue(depth));
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else {
                    expect(']');
                    return list;
                }
            }
            throw new IllegalArgumentException("Unterminated array");
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Invalid unicode escape");
                            }
                            int cp = Integer.parseInt(src.substring(pos, pos + 4), 16);
                            sb.append((char) cp);
                            pos += 4;
                        }
                        default -> sb.append(esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Boolean parseBoolean() {
            if (src.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("Invalid boolean");
        }

        private Object parseNull() {
            if (src.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IllegalArgumentException("Invalid null");
        }

        private Number parseNumber() {
            int start = pos;
            if (src.charAt(pos) == '-') pos++;
            while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            boolean floating = false;
            if (pos < src.length() && src.charAt(pos) == '.') {
                floating = true;
                pos++;
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            }
            if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                floating = true;
                pos++;
                if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) pos++;
                while (pos < src.length() && Character.isDigit(src.charAt(pos))) pos++;
            }
            String token = src.substring(start, pos);
            return floating ? Double.parseDouble(token) : Long.parseLong(token);
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "'");
            }
            pos++;
        }
    }
}
