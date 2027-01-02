package io.openshield.core.privacy;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;

/**
 * Zero-dependency, zero-DNS literal IPv4/IPv6 normalizer (RFC 5952 canonical output) and
 * fail-closed CIDR-aware trusted-proxy client IP resolver.
 * <ul>
 *   <li>Never invokes {@code InetAddress.getByName}, eliminating blocking reverse/forward DNS DoS vectors.</li>
 *   <li>Strips ephemeral ports ({@code 203.0.113.10:54321}, {@code [2001:db8::1]:54321}) and IPv6 zone IDs.</li>
 *   <li>Canonicalizes IPv6 addresses per RFC 5952 §4 and IPv4-mapped IPv6 literals ({@code ::ffff:203.0.113.10}
 *       -&gt; {@code 203.0.113.10}) so equivalent representations always hash and bucket identically.</li>
 *   <li>Fails closed when {@code directPeerIp} is {@code null}, blank, or unparseable, and rejects
 *       {@code X-Forwarded-For} / {@code CF-Connecting-IP} whenever the direct TCP peer is outside
 *       {@code trustedProxies} (or Cloudflare CIDRs in {@code CLOUDFLARE} mode).</li>
 * </ul>
 */
public final class ClientIpResolver {

    public enum Strategy {
        RIGHTMOST_FORWARDED_FOR,
        CLOUDFLARE,
        DIRECT
    }

    public static final List<String> DEFAULT_TRUSTED_PROXY_CIDRS = List.of(
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10"
    );

    public static final List<String> CLOUDFLARE_PROXY_CIDRS = List.of(
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
            "2400:cb00::/32",
            "2606:4700::/32",
            "2803:f800::/32",
            "2405:b500::/32",
            "2405:8100::/32",
            "2a06:98c0::/29",
            "2c0f:f248::/32"
    );

    private static final int MAX_RAW_IP_TOKEN_LEN = 80;
    private static final int MAX_XFF_HEADER_LEN = 2048;

    private record ParsedIp(byte[] bytes, String canonical) {
    }

    private record CidrBlock(byte[] networkBytes, int prefixBits) {
        boolean matches(byte[] candidate) {
            if (candidate.length != networkBytes.length) {
                return false;
            }
            int fullBytes = prefixBits / 8;
            int remBits = prefixBits % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != networkBytes[i]) {
                    return false;
                }
            }
            if (remBits > 0) {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                return (candidate[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
            }
            return true;
        }
    }

    private static final List<CidrBlock> DEFAULT_TRUSTED_BLOCKS = compileCidrs(DEFAULT_TRUSTED_PROXY_CIDRS);
    private static final List<CidrBlock> CLOUDFLARE_BLOCKS = compileCidrs(CLOUDFLARE_PROXY_CIDRS);

    private final Strategy strategy;
    private final List<CidrBlock> trustedBlocks;
    private final boolean usingDefaultTrustedProxies;
    private final int maxTrustedProxyHops;
    private final LongAdder invalidPeerFallbacks = new LongAdder();
    private final LongAdder trustedProxyMatches = new LongAdder();

    public ClientIpResolver(Strategy strategy, List<String> customTrustedProxies, int maxTrustedProxyHops) {
        this.strategy = (strategy == null) ? Strategy.RIGHTMOST_FORWARDED_FOR : strategy;
        this.maxTrustedProxyHops = Math.max(1, Math.min(16, maxTrustedProxyHops <= 0 ? 2 : maxTrustedProxyHops));
        if (customTrustedProxies != null && !customTrustedProxies.isEmpty()) {
            this.trustedBlocks = compileCidrs(customTrustedProxies);
            this.usingDefaultTrustedProxies = false;
        } else {
            this.trustedBlocks = DEFAULT_TRUSTED_BLOCKS;
            this.usingDefaultTrustedProxies = true;
        }
    }

    public String resolve(String xForwardedFor, String cfConnectingIp, String directPeerIp) {
        ParsedIp parsedPeer = parseLiteralIp(directPeerIp);
        if (parsedPeer == null) {
            // Fail-closed: if the direct TCP peer cannot be parsed as a valid IP literal,
            // never trust spoofable X-Forwarded-For / CF-Connecting-IP headers.
            invalidPeerFallbacks.increment();
            return "unknown";
        }
        if (strategy == Strategy.DIRECT) {
            return parsedPeer.canonical();
        }

        // Peer Trust Gate: ignore all forwarding headers when the direct TCP peer is NOT a trusted proxy.
        if (!isTrustedPeer(parsedPeer.bytes())) {
            return parsedPeer.canonical();
        }
        trustedProxyMatches.increment();

        if (strategy == Strategy.CLOUDFLARE) {
            ParsedIp cf = parseLiteralIp(cfConnectingIp);
            if (cf != null) {
                return cf.canonical();
            }
        }

        if (xForwardedFor != null && !xForwardedFor.isBlank() && xForwardedFor.length() <= MAX_XFF_HEADER_LEN) {
            String[] hops = xForwardedFor.split(",");
            int skippedTrusted = 0;
            String lastValidTrusted = null;
            for (int i = hops.length - 1; i >= 0; i--) {
                ParsedIp candidate = parseLiteralIp(hops[i]);
                if (candidate == null) {
                    // Stop peeling on malformed hop rather than skipping past untrusted garbage.
                    break;
                }
                if (skippedTrusted < maxTrustedProxyHops && isTrustedHop(candidate.bytes())) {
                    lastValidTrusted = candidate.canonical();
                    skippedTrusted++;
                    continue;
                }
                return candidate.canonical();
            }
            if (lastValidTrusted != null) {
                return lastValidTrusted;
            }
        }

        return parsedPeer.canonical();
    }

    public boolean isUsingDefaultTrustedProxies() {
        return usingDefaultTrustedProxies;
    }

    public long invalidPeerFallbacks() {
        return invalidPeerFallbacks.sum();
    }

    public long trustedProxyMatches() {
        return trustedProxyMatches.sum();
    }

    /**
     * Strictly validates, strips ports/brackets/zone-ids, and canonicalizes an IPv4 or IPv6 literal
     * (RFC 5952 §4 for IPv6, decimal dotted-quad for IPv4 and IPv4-mapped IPv6).
     * Returns {@code null} if invalid.
     */
    public static String normalizeIpLiteral(String raw) {
        ParsedIp parsed = parseLiteralIp(raw);
        return (parsed != null) ? parsed.canonical() : null;
    }

    private boolean isTrustedPeer(byte[] ipBytes) {
        if (matchesAny(ipBytes, trustedBlocks)) {
            return true;
        }
        return strategy == Strategy.CLOUDFLARE && matchesAny(ipBytes, CLOUDFLARE_BLOCKS);
    }

    private boolean isTrustedHop(byte[] ipBytes) {
        if (matchesAny(ipBytes, trustedBlocks)) {
            return true;
        }
        return strategy == Strategy.CLOUDFLARE && matchesAny(ipBytes, CLOUDFLARE_BLOCKS);
    }

    private static boolean matchesAny(byte[] ipBytes, List<CidrBlock> blocks) {
        for (CidrBlock block : blocks) {
            if (block.matches(ipBytes)) {
                return true;
            }
        }
        return false;
    }

    private static List<CidrBlock> compileCidrs(List<String> specs) {
        List<CidrBlock> out = new ArrayList<>();
        if (specs == null) {
            return out;
        }
        for (String rawSpec : specs) {
            if (rawSpec == null || rawSpec.isBlank()) {
                continue;
            }
            String trimmed = rawSpec.trim();
            int slash = trimmed.indexOf('/');
            String ipPart = (slash >= 0) ? trimmed.substring(0, slash) : trimmed;
            ParsedIp parsed = parseLiteralIp(ipPart);
            if (parsed == null) {
                continue;
            }
            int maxBits = parsed.bytes().length * 8;
            int prefix = maxBits;
            if (slash >= 0) {
                try {
                    prefix = Integer.parseInt(trimmed.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    continue;
                }
                if (prefix < 0 || prefix > maxBits) {
                    continue;
                }
            }
            out.add(new CidrBlock(parsed.bytes(), prefix));
        }
        return List.copyOf(out);
    }

    private static ParsedIp parseLiteralIp(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty() || s.length() > MAX_RAW_IP_TOKEN_LEN) {
            return null;
        }

        // 1. Bracketed IPv6 with optional :port -> [2001:db8::1]:443
        if (s.charAt(0) == '[') {
            int close = s.indexOf(']');
            if (close <= 1) {
                return null;
            }
            if (close + 1 < s.length()) {
                if (s.charAt(close + 1) != ':' || !isValidPort(s.substring(close + 2))) {
                    return null;
                }
            }
            s = s.substring(1, close);
        }

        // 2. Strip optional IPv6 zone index (%eth0)
        int pct = s.indexOf('%');
        if (pct >= 0) {
            if (pct == 0) {
                return null;
            }
            s = s.substring(0, pct);
        }

        int firstColon = s.indexOf(':');
        if (firstColon < 0) {
            byte[] v4 = parseIpv4Bytes(s);
            return (v4 != null) ? new ParsedIp(v4, formatIpv4(v4)) : null;
        }

        // 3. IPv4 with port -> 203.0.113.10:54321 (exactly one colon and contains '.')
        int secondColon = s.indexOf(':', firstColon + 1);
        if (secondColon < 0 && s.indexOf('.') >= 0) {
            String host = s.substring(0, firstColon);
            String port = s.substring(firstColon + 1);
            if (!isValidPort(port)) {
                return null;
            }
            byte[] v4 = parseIpv4Bytes(host);
            return (v4 != null) ? new ParsedIp(v4, formatIpv4(v4)) : null;
        }

        // 4. IPv6 literal (with optional embedded IPv4 tail like ::ffff:203.0.113.10)
        byte[] v6 = parseIpv6Bytes(s);
        if (v6 == null) {
            return null;
        }
        if (isIpv4MappedIpv6(v6)) {
            byte[] v4 = new byte[]{v6[12], v6[13], v6[14], v6[15]};
            return new ParsedIp(v4, formatIpv4(v4));
        }
        return new ParsedIp(v6, formatIpv6Canonical(v6));
    }

    /**
     * Serializes a 16-byte IPv6 address into canonical RFC 5952 §4 text form:
     * lowercase hexadecimal, leading zeros suppressed per group, and the leftmost
     * longest contiguous run of two or more all-zero 16-bit groups compressed to {@code ::}.
     */
    static String formatIpv6Canonical(byte[] b) {
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = ((b[i * 2] & 0xFF) << 8) | (b[i * 2 + 1] & 0xFF);
        }

        int bestStart = -1;
        int bestLen = 0;
        int runStart = -1;
        int runLen = 0;
        for (int i = 0; i < 8; i++) {
            if (groups[i] == 0) {
                if (runStart < 0) {
                    runStart = i;
                    runLen = 1;
                } else {
                    runLen++;
                }
                if (runLen > bestLen) {
                    bestStart = runStart;
                    bestLen = runLen;
                }
            } else {
                runStart = -1;
                runLen = 0;
            }
        }
        if (bestLen < 2) {
            bestStart = -1;
            bestLen = 0;
        }

        StringBuilder sb = new StringBuilder(39);
        int i = 0;
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen;
                continue;
            }
            if (i > 0 && i != bestStart + bestLen) {
                sb.append(':');
            }
            sb.append(Integer.toHexString(groups[i]));
            i++;
        }
        return sb.toString();
    }

    private static boolean isValidPort(String portStr) {
        if (portStr.isEmpty() || portStr.length() > 5) {
            return false;
        }
        int val = 0;
        for (int i = 0; i < portStr.length(); i++) {
            char c = portStr.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
            val = val * 10 + (c - '0');
        }
        return val >= 1 && val <= 65535;
    }

    private static byte[] parseIpv4Bytes(String s) {
        if (s.length() < 7 || s.length() > 15) {
            return null;
        }
        byte[] out = new byte[4];
        int partIdx = 0;
        int acc = 0;
        int digits = 0;
        boolean leadingZero = false;
        for (int i = 0; i <= s.length(); i++) {
            if (i == s.length() || s.charAt(i) == '.') {
                if (digits == 0 || partIdx >= 4 || acc > 255) {
                    return null;
                }
                out[partIdx++] = (byte) acc;
                acc = 0;
                digits = 0;
                leadingZero = false;
            } else {
                char c = s.charAt(i);
                if (c < '0' || c > '9' || leadingZero || digits >= 3) {
                    return null;
                }
                if (digits == 0 && c == '0') {
                    leadingZero = true;
                }
                acc = acc * 10 + (c - '0');
                digits++;
            }
        }
        return (partIdx == 4) ? out : null;
    }

    private static String formatIpv4(byte[] b) {
        return (b[0] & 0xFF) + "." + (b[1] & 0xFF) + "." + (b[2] & 0xFF) + "." + (b[3] & 0xFF);
    }

    private static boolean isIpv4MappedIpv6(byte[] b) {
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return b[10] == (byte) 0xFF && b[11] == (byte) 0xFF;
    }

    private static byte[] parseIpv6Bytes(String s) {
        if (s.length() < 2 || s.contains(":::")) {
            return null;
        }
        int doubleColon = s.indexOf("::");
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 2) >= 0) {
            return null;
        }

        String leftPart = (doubleColon >= 0) ? s.substring(0, doubleColon) : s;
        String rightPart = (doubleColon >= 0) ? s.substring(doubleColon + 2) : "";

        if (doubleColon < 0 && (s.startsWith(":") || s.endsWith(":"))) {
            return null;
        }
        if (doubleColon >= 0) {
            if (leftPart.startsWith(":") || rightPart.endsWith(":")) {
                return null;
            }
        }

        List<Integer> leftGroups = parseIpv6Side(leftPart, rightPart.isEmpty() && doubleColon < 0);
        if (leftGroups == null) {
            return null;
        }
        List<Integer> rightGroups = (doubleColon >= 0) ? parseIpv6Side(rightPart, true) : List.of();
        if (rightGroups == null) {
            return null;
        }

        int totalGroups = leftGroups.size() + rightGroups.size();
        if (doubleColon >= 0) {
            if (totalGroups >= 8) {
                return null;
            }
        } else if (totalGroups != 8) {
            return null;
        }

        byte[] out = new byte[16];
        int pos = 0;
        for (int g : leftGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        int zeroGroups = 8 - totalGroups;
        pos += zeroGroups * 2;
        for (int g : rightGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        return out;
    }

    private static List<Integer> parseIpv6Side(String part, boolean allowTrailingIpv4) {
        if (part.isEmpty()) {
            return List.of();
        }
        String[] tokens = part.split(":", -1);
        List<Integer> groups = new ArrayList<>(tokens.length + 1);
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (allowTrailingIpv4 && i == tokens.length - 1 && tok.indexOf('.') >= 0) {
                byte[] v4 = parseIpv4Bytes(tok);
                if (v4 == null) {
                    return null;
                }
                groups.add(((v4[0] & 0xFF) << 8) | (v4[1] & 0xFF));
                groups.add(((v4[2] & 0xFF) << 8) | (v4[3] & 0xFF));
                continue;
            }
            if (tok.length() > 4) {
                return null;
            }
            int val = 0;
            for (int cIdx = 0; cIdx < tok.length(); cIdx++) {
                int d = Character.digit(tok.charAt(cIdx), 16);
                if (d < 0) {
                    return null;
                }
                val = (val << 4) | d;
            }
            groups.add(val);
        }
        return groups;
    }
}
