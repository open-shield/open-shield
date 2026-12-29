package io.openshield.core;

import java.util.List;
import java.util.Set;

/**
 * Immutable configuration for {@link ShieldEngine}.
 * Includes production-safe defaults designed for zero false positives on real human users.
 */
public record ShieldConfig(
        boolean enabled,
        ShieldMode mode,
        int maxTrackedActors,
        boolean honeypotEnabled,
        long honeypotBanSeconds,
        int honeypotHttpStatus,
        Set<String> honeypotExactPaths,
        List<String> honeypotPathPrefixes,
        List<String> honeypotFileExtensions,
        Set<String> safeExcludedPaths,
        boolean preAuthBurstEnabled,
        int preAuthBurstMaxRequests,
        int preAuthBurstWindowSeconds,
        boolean autoQuarantineEnabled,
        int autoQuarantineMaxErrors,
        int autoQuarantineWindowSeconds,
        long autoQuarantineBaseBanSeconds,
        long autoQuarantineMaxBanSeconds,
        String privacySaltSeed
) {

    public static final Set<String> DEFAULT_HONEYPOT_EXACT_PATHS = Set.of(
            "/.env",
            "/.env.local",
            "/.env.prod",
            "/.env.production",
            "/.git/config",
            "/.git/head",
            "/wp-login.php",
            "/xmlrpc.php",
            "/phpmyadmin",
            "/pma",
            "/admin.php",
            "/config.php",
            "/phpinfo.php",
            "/actuator/env",
            "/actuator/heapdump",
            "/actuator/threaddump",
            "/actuator/mappings",
            "/server-status",
            "/debug/pprof"
    );

    public static final List<String> DEFAULT_HONEYPOT_PREFIXES = List.of(
            "/.git/",
            "/wp-admin/",
            "/wp-includes/",
            "/phpmyadmin/",
            "/vendor/phpunit/",
            "/.aws/",
            "/.ssh/"
    );

    public static final List<String> DEFAULT_HONEYPOT_EXTENSIONS = List.of(
            ".sql",
            ".bak",
            ".old",
            ".swp",
            ".pem",
            ".key",
            ".pkcs12"
    );

    public static final Set<String> DEFAULT_SAFE_EXCLUDED_PATHS = Set.of(
            "/actuator/health",
            "/actuator/info",
            "/favicon.ico",
            "/robots.txt"
    );

    public static Builder builder() {
        return new Builder();
    }

    public static ShieldConfig defaults() {
        return builder().build();
    }

    public static final class Builder {
        private boolean enabled = true;
        private ShieldMode mode = ShieldMode.ENFORCE;
        private int maxTrackedActors = 50_000;

        private boolean honeypotEnabled = true;
        private long honeypotBanSeconds = 86_400L;
        private int honeypotHttpStatus = 403;
        private Set<String> honeypotExactPaths = DEFAULT_HONEYPOT_EXACT_PATHS;
        private List<String> honeypotPathPrefixes = DEFAULT_HONEYPOT_PREFIXES;
        private List<String> honeypotFileExtensions = DEFAULT_HONEYPOT_EXTENSIONS;
        private Set<String> safeExcludedPaths = DEFAULT_SAFE_EXCLUDED_PATHS;

        private boolean preAuthBurstEnabled = true;
        private int preAuthBurstMaxRequests = 120;
        private int preAuthBurstWindowSeconds = 10;

        private boolean autoQuarantineEnabled = true;
        private int autoQuarantineMaxErrors = 20;
        private int autoQuarantineWindowSeconds = 30;
        private long autoQuarantineBaseBanSeconds = 900L;
        private long autoQuarantineMaxBanSeconds = 86_400L;

        private String privacySaltSeed = "";

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public Builder mode(ShieldMode mode) {
            this.mode = (mode == null) ? ShieldMode.ENFORCE : mode;
            return this;
        }

        public Builder maxTrackedActors(int maxTrackedActors) {
            this.maxTrackedActors = Math.max(256, maxTrackedActors);
            return this;
        }

        public Builder honeypotEnabled(boolean honeypotEnabled) {
            this.honeypotEnabled = honeypotEnabled;
            return this;
        }

        public Builder honeypotBanSeconds(long honeypotBanSeconds) {
            this.honeypotBanSeconds = Math.max(10L, honeypotBanSeconds);
            return this;
        }

        public Builder honeypotHttpStatus(int honeypotHttpStatus) {
            this.honeypotHttpStatus = honeypotHttpStatus;
            return this;
        }

        public Builder honeypotExactPaths(Set<String> paths) {
            if (paths != null) {
                this.honeypotExactPaths = Set.copyOf(paths);
            }
            return this;
        }

        public Builder honeypotPathPrefixes(List<String> prefixes) {
            if (prefixes != null) {
                this.honeypotPathPrefixes = List.copyOf(prefixes);
            }
            return this;
        }

        public Builder honeypotFileExtensions(List<String> extensions) {
            if (extensions != null) {
                this.honeypotFileExtensions = List.copyOf(extensions);
            }
            return this;
        }

        public Builder safeExcludedPaths(Set<String> paths) {
            if (paths != null) {
                this.safeExcludedPaths = Set.copyOf(paths);
            }
            return this;
        }

        public Builder preAuthBurstEnabled(boolean preAuthBurstEnabled) {
            this.preAuthBurstEnabled = preAuthBurstEnabled;
            return this;
        }

        public Builder preAuthBurstMaxRequests(int maxRequests) {
            this.preAuthBurstMaxRequests = Math.max(1, maxRequests);
            return this;
        }

        public Builder preAuthBurstWindowSeconds(int windowSeconds) {
            this.preAuthBurstWindowSeconds = Math.max(1, windowSeconds);
            return this;
        }

        public Builder autoQuarantineEnabled(boolean autoQuarantineEnabled) {
            this.autoQuarantineEnabled = autoQuarantineEnabled;
            return this;
        }

        public Builder autoQuarantineMaxErrors(int maxErrors) {
            this.autoQuarantineMaxErrors = Math.max(2, maxErrors);
            return this;
        }

        public Builder autoQuarantineWindowSeconds(int windowSeconds) {
            this.autoQuarantineWindowSeconds = Math.max(1, windowSeconds);
            return this;
        }

        public Builder autoQuarantineBaseBanSeconds(long baseBanSeconds) {
            this.autoQuarantineBaseBanSeconds = Math.max(5L, baseBanSeconds);
            return this;
        }

        public Builder autoQuarantineMaxBanSeconds(long maxBanSeconds) {
            this.autoQuarantineMaxBanSeconds = Math.max(this.autoQuarantineBaseBanSeconds, maxBanSeconds);
            return this;
        }

        public Builder privacySaltSeed(String privacySaltSeed) {
            this.privacySaltSeed = (privacySaltSeed == null) ? "" : privacySaltSeed;
            return this;
        }

        public ShieldConfig build() {
            long effectiveMaxBan = Math.max(autoQuarantineBaseBanSeconds, autoQuarantineMaxBanSeconds);
            return new ShieldConfig(
                    enabled,
                    mode,
                    maxTrackedActors,
                    honeypotEnabled,
                    honeypotBanSeconds,
                    honeypotHttpStatus,
                    honeypotExactPaths,
                    honeypotPathPrefixes,
                    honeypotFileExtensions,
                    safeExcludedPaths,
                    preAuthBurstEnabled,
                    preAuthBurstMaxRequests,
                    preAuthBurstWindowSeconds,
                    autoQuarantineEnabled,
                    autoQuarantineMaxErrors,
                    autoQuarantineWindowSeconds,
                    autoQuarantineBaseBanSeconds,
                    effectiveMaxBan,
                    privacySaltSeed
            );
        }
    }
}
