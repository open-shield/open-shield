package io.openshield.core.internal;

import io.openshield.core.BlockReason;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Evaluates incoming URI paths for deception honeypot traps and directory-traversal payloads.
 * <p>
 * Normalizes duplicate slashes, case, query strings, and percent-encoded characters
 * ({@code %2e}, {@code %2f}, {@code %00}) before matching so attackers cannot bypass
 * traps with encoding tricks like {@code /%2eenv} or {@code ///wp-login.php}.
 */
public final class HoneypotMatcher {

    public record MatchResult(boolean matched, BlockReason reason, String matchedRule) {
        private static final MatchResult NONE = new MatchResult(false, BlockReason.NONE, null);

        public static MatchResult none() {
            return NONE;
        }
    }

    private final Set<String> exactPaths;
    private final List<String> pathPrefixes;
    private final List<String> fileExtensions;
    private final Set<String> safeExcludedPaths;

    public HoneypotMatcher(
            Set<String> exactPaths,
            List<String> pathPrefixes,
            List<String> fileExtensions,
            Set<String> safeExcludedPaths
    ) {
        this.exactPaths = exactPaths.stream()
                .map(p -> p.toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
        this.pathPrefixes = pathPrefixes.stream()
                .map(p -> p.toLowerCase(Locale.ROOT))
                .toList();
        this.fileExtensions = fileExtensions.stream()
                .map(e -> e.toLowerCase(Locale.ROOT))
                .toList();
        this.safeExcludedPaths = safeExcludedPaths.stream()
                .map(p -> p.toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    public static final int MAX_RAW_PATH_LENGTH = 4096;

    public boolean isSafeExcludedPath(String rawPath) {
        if (rawPath != null && rawPath.length() > MAX_RAW_PATH_LENGTH) {
            return false;
        }
        String clean = stripQueryAndNormalizeSlashes(rawPath);
        return safeExcludedPaths.contains(clean);
    }

    public MatchResult inspect(String rawPath, boolean honeypotTrapsEnabled) {
        if (rawPath == null || rawPath.isEmpty()) {
            return MatchResult.none();
        }
        if (rawPath.length() > MAX_RAW_PATH_LENGTH) {
            return new MatchResult(true, BlockReason.PATH_TRAVERSAL, "excessive-path-length");
        }

        int qIndex = rawPath.indexOf('?');
        String pathPart = (qIndex >= 0) ? rawPath.substring(0, qIndex) : rawPath;

        // 1. Decode up to twice to catch single and double URL-encoded traversal (%2e%2e / %252e%252e).
        String decodedOnce = percentDecodeSafe(pathPart);
        if (decodedOnce == null) {
            return new MatchResult(true, BlockReason.PATH_TRAVERSAL, "malformed-percent-encoding");
        }
        String decoded = percentDecodeSafe(decodedOnce);
        if (decoded == null) {
            return new MatchResult(true, BlockReason.PATH_TRAVERSAL, "malformed-double-encoding");
        }

        // Null-byte or backslash path-confusion payloads.
        if (decoded.indexOf('\0') >= 0 || decoded.indexOf('\\') >= 0) {
            return new MatchResult(true, BlockReason.PATH_TRAVERSAL, "null-or-backslash-injection");
        }

        String normalized = collapseSlashes(decoded).toLowerCase(Locale.ROOT);
        if (containsDotDotSegment(normalized)) {
            return new MatchResult(true, BlockReason.PATH_TRAVERSAL, "dot-dot-traversal");
        }

        if (!honeypotTrapsEnabled || safeExcludedPaths.contains(normalized)) {
            return MatchResult.none();
        }

        if (exactPaths.contains(normalized)) {
            return new MatchResult(true, BlockReason.HONEYPOT_TRAP, "honeypot-exact:" + normalized);
        }

        for (String prefix : pathPrefixes) {
            if (normalized.startsWith(prefix)) {
                return new MatchResult(true, BlockReason.HONEYPOT_TRAP, "honeypot-prefix:" + prefix);
            }
        }

        String lastSegment = lastSegmentOf(normalized);
        for (String ext : fileExtensions) {
            if (lastSegment.endsWith(ext) && lastSegment.length() > ext.length()) {
                return new MatchResult(true, BlockReason.HONEYPOT_TRAP, "honeypot-ext:" + ext);
            }
        }

        return MatchResult.none();
    }

    private static String stripQueryAndNormalizeSlashes(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "/";
        }
        int qIndex = rawPath.indexOf('?');
        String pathPart = (qIndex >= 0) ? rawPath.substring(0, qIndex) : rawPath;
        return collapseSlashes(pathPart).toLowerCase(Locale.ROOT);
    }

    private static String collapseSlashes(String path) {
        if (path.isEmpty()) {
            return "/";
        }
        StringBuilder sb = new StringBuilder(path.length() + 1);
        if (path.charAt(0) != '/') {
            sb.append('/');
        }
        boolean prevSlash = false;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '/') {
                if (!prevSlash) {
                    sb.append('/');
                }
                prevSlash = true;
            } else {
                sb.append(c);
                prevSlash = false;
            }
        }
        if (sb.length() > 1 && sb.charAt(sb.length() - 1) == '/') {
            // Keep trailing slash copy awareness via prefix matching; exact paths use no trailing slash.
            return sb.toString();
        }
        return sb.toString();
    }

    private static boolean containsDotDotSegment(String normalizedPath) {
        String[] segments = normalizedPath.split("/");
        for (String seg : segments) {
            if ("..".equals(seg) || ".;".equals(seg) || "..;".equals(seg)) {
                return true;
            }
        }
        return false;
    }

    private static String lastSegmentOf(String path) {
        int slash = path.lastIndexOf('/');
        return (slash >= 0 && slash + 1 < path.length()) ? path.substring(slash + 1) : path;
    }

    private static String percentDecodeSafe(String input) {
        if (input.indexOf('%') < 0) {
            return input;
        }
        StringBuilder out = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '%') {
                if (i + 2 >= input.length()) {
                    return null;
                }
                int hi = Character.digit(input.charAt(i + 1), 16);
                int lo = Character.digit(input.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    return null;
                }
                out.append((char) ((hi << 4) | lo));
                i += 2;
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
