package io.openshield.spring;

import io.openshield.core.ShieldConfig;
import io.openshield.core.ShieldMode;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Externalized YAML/properties configuration for OpenShield (`openshield.*`).
 */
@ConfigurationProperties(prefix = "openshield")
public class OpenShieldProperties {

    private boolean enabled = true;
    private ShieldMode mode = ShieldMode.ENFORCE;
    private IpResolutionStrategy ipStrategy = IpResolutionStrategy.RIGHTMOST_FORWARDED_FOR;
    private int maxTrackedActors = 50_000;
    private List<String> safeExcludedPaths = new ArrayList<>(ShieldConfig.DEFAULT_SAFE_EXCLUDED_PATHS);
    private String privacySaltSeed = "";

    private final Honeypot honeypot = new Honeypot();
    private final PreAuthBurst preAuthBurst = new PreAuthBurst();
    private final AutoQuarantine autoQuarantine = new AutoQuarantine();

    public ShieldConfig toShieldConfig() {
        Set<String> mergedExactPaths = new LinkedHashSet<>(ShieldConfig.DEFAULT_HONEYPOT_EXACT_PATHS);
        if (honeypot.getExtraPaths() != null) {
            for (String extra : honeypot.getExtraPaths()) {
                if (extra != null && !extra.isBlank()) {
                    String trimmed = extra.trim();
                    mergedExactPaths.add(trimmed.startsWith("/") ? trimmed : "/" + trimmed);
                }
            }
        }

        List<String> mergedPrefixes = new ArrayList<>(ShieldConfig.DEFAULT_HONEYPOT_PREFIXES);
        if (honeypot.getExtraPrefixes() != null) {
            for (String prefix : honeypot.getExtraPrefixes()) {
                if (prefix != null && !prefix.isBlank()) {
                    String trimmed = prefix.trim();
                    mergedPrefixes.add(trimmed.startsWith("/") ? trimmed : "/" + trimmed);
                }
            }
        }

        Set<String> safePaths = (safeExcludedPaths == null || safeExcludedPaths.isEmpty())
                ? ShieldConfig.DEFAULT_SAFE_EXCLUDED_PATHS
                : new LinkedHashSet<>(safeExcludedPaths);

        return ShieldConfig.builder()
                .enabled(enabled)
                .mode(mode)
                .maxTrackedActors(maxTrackedActors)
                .safeExcludedPaths(safePaths)
                .privacySaltSeed(privacySaltSeed)
                .honeypotEnabled(honeypot.isEnabled())
                .honeypotBanSeconds(honeypot.getBanSeconds())
                .honeypotHttpStatus(honeypot.getHttpStatus())
                .honeypotExactPaths(mergedExactPaths)
                .honeypotPathPrefixes(mergedPrefixes)
                .preAuthBurstEnabled(preAuthBurst.isEnabled())
                .preAuthBurstMaxRequests(preAuthBurst.getMaxRequests())
                .preAuthBurstWindowSeconds(preAuthBurst.getWindowSeconds())
                .autoQuarantineEnabled(autoQuarantine.isEnabled())
                .autoQuarantineMaxErrors(autoQuarantine.getMaxErrors())
                .autoQuarantineWindowSeconds(autoQuarantine.getWindowSeconds())
                .autoQuarantineBaseBanSeconds(autoQuarantine.getBaseBanSeconds())
                .autoQuarantineMaxBanSeconds(autoQuarantine.getMaxBanSeconds())
                .build();
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public ShieldMode getMode() {
        return mode;
    }

    public void setMode(ShieldMode mode) {
        this.mode = mode;
    }

    public IpResolutionStrategy getIpStrategy() {
        return ipStrategy;
    }

    public void setIpStrategy(IpResolutionStrategy ipStrategy) {
        this.ipStrategy = ipStrategy;
    }

    public int getMaxTrackedActors() {
        return maxTrackedActors;
    }

    public void setMaxTrackedActors(int maxTrackedActors) {
        this.maxTrackedActors = maxTrackedActors;
    }

    public List<String> getSafeExcludedPaths() {
        return safeExcludedPaths;
    }

    public void setSafeExcludedPaths(List<String> safeExcludedPaths) {
        this.safeExcludedPaths = safeExcludedPaths;
    }

    public String getPrivacySaltSeed() {
        return privacySaltSeed;
    }

    public void setPrivacySaltSeed(String privacySaltSeed) {
        this.privacySaltSeed = privacySaltSeed;
    }

    public Honeypot getHoneypot() {
        return honeypot;
    }

    public PreAuthBurst getPreAuthBurst() {
        return preAuthBurst;
    }

    public AutoQuarantine getAutoQuarantine() {
        return autoQuarantine;
    }

    public static class Honeypot {
        private boolean enabled = true;
        private long banSeconds = 86_400L;
        private int httpStatus = 403;
        private List<String> extraPaths = new ArrayList<>();
        private List<String> extraPrefixes = new ArrayList<>();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getBanSeconds() {
            return banSeconds;
        }

        public void setBanSeconds(long banSeconds) {
            this.banSeconds = banSeconds;
        }

        public int getHttpStatus() {
            return httpStatus;
        }

        public void setHttpStatus(int httpStatus) {
            this.httpStatus = httpStatus;
        }

        public List<String> getExtraPaths() {
            return extraPaths;
        }

        public void setExtraPaths(List<String> extraPaths) {
            this.extraPaths = extraPaths;
        }

        public List<String> getExtraPrefixes() {
            return extraPrefixes;
        }

        public void setExtraPrefixes(List<String> extraPrefixes) {
            this.extraPrefixes = extraPrefixes;
        }
    }

    public static class PreAuthBurst {
        private boolean enabled = true;
        private int maxRequests = 120;
        private int windowSeconds = 10;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public int getMaxRequests() {
            return maxRequests;
        }

        public void setMaxRequests(int maxRequests) {
            this.maxRequests = maxRequests;
        }

        public int getWindowSeconds() {
            return windowSeconds;
        }

        public void setWindowSeconds(int windowSeconds) {
            this.windowSeconds = windowSeconds;
        }
    }

    public static class AutoQuarantine {
        private boolean enabled = true;
        private int maxErrors = 20;
        private int windowSeconds = 30;
        private long baseBanSeconds = 900L;
        private long maxBanSeconds = 86_400L;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public int getMaxErrors() {
            return maxErrors;
        }

        public void setMaxErrors(int maxErrors) {
            this.maxErrors = maxErrors;
        }

        public int getWindowSeconds() {
            return windowSeconds;
        }

        public void setWindowSeconds(int windowSeconds) {
            this.windowSeconds = windowSeconds;
        }

        public long getBaseBanSeconds() {
            return baseBanSeconds;
        }

        public void setBaseBanSeconds(long baseBanSeconds) {
            this.baseBanSeconds = baseBanSeconds;
        }

        public long getMaxBanSeconds() {
            return maxBanSeconds;
        }

        public void setMaxBanSeconds(long maxBanSeconds) {
            this.maxBanSeconds = maxBanSeconds;
        }
    }
}
