package io.openshield.spring;

import io.openshield.core.ResourceExtractionRule;
import io.openshield.core.RouteQuotaRule;
import io.openshield.core.ShieldConfig;
import io.openshield.core.ShieldMode;
import io.openshield.core.TierQuotaConfig;
import io.openshield.core.TrustedQuotaBehavior;
import io.openshield.core.privacy.PrivacyIpHasher;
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
    private List<String> trustedProxies = new ArrayList<>();
    private int maxTrustedProxyHops = 2;
    private int maxTrackedActors = 50_000;
    private List<String> safeExcludedPaths = new ArrayList<>(ShieldConfig.DEFAULT_SAFE_EXCLUDED_PATHS);
    private List<String> trustedRoles = new ArrayList<>(List.of("ROLE_DOCTOR", "ROLE_ADMIN"));
    private TrustedQuotaBehavior trustedQuotaBehavior = TrustedQuotaBehavior.REVOKE_SESSION_AND_ALERT;
    private String privacySaltSeed = "";

    private final Honeypot honeypot = new Honeypot();
    private final PreAuthBurst preAuthBurst = new PreAuthBurst();
    private final AutoQuarantine autoQuarantine = new AutoQuarantine();
    private final Quotas quotas = new Quotas();
    private final Exfiltration exfiltration = new Exfiltration();
    private final Browser browser = new Browser();
    private final Form form = new Form();
    private final Ai ai = new Ai();
    private final Bola bola = new Bola();
    private final ControlPlane controlPlane = new ControlPlane();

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

        List<RouteQuotaRule> mappedRoutes = new ArrayList<>();
        if (quotas.getRoutes() != null) {
            for (RouteRuleProperties r : quotas.getRoutes()) {
                if (r.getPathPrefix() == null || r.getPathPrefix().isBlank()) {
                    continue;
                }
                TierQuotaConfig dedicated = (r.getDedicatedCapacity() > 0 && r.getDedicatedRefillPerSecond() > 0.0)
                        ? new TierQuotaConfig(r.getDedicatedCapacity(), r.getDedicatedRefillPerSecond())
                        : null;
                mappedRoutes.add(new RouteQuotaRule(
                        r.getName(),
                        r.getMethod(),
                        r.getPathPrefix(),
                        r.getCost(),
                        dedicated
                ));
            }
        }

        List<ResourceExtractionRule> mappedExtractionRules = new ArrayList<>();
        if (exfiltration.getPatterns() != null) {
            for (ResourcePatternProperties p : exfiltration.getPatterns()) {
                if (p.getPathRegex() != null && !p.getPathRegex().isBlank()) {
                    mappedExtractionRules.add(new ResourceExtractionRule(p.getCategory(), p.getPathRegex()));
                }
            }
        }

        String effectivePrivacySeed = (privacySaltSeed != null && !privacySaltSeed.isBlank())
                ? privacySaltSeed
                : PrivacyIpHasher.deriveFleetPrivacySeed(controlPlane.getHmacSecret());

        return ShieldConfig.builder()
                .enabled(enabled)
                .mode(mode)
                .maxTrackedActors(maxTrackedActors)
                .safeExcludedPaths(safePaths)
                .privacySaltSeed(effectivePrivacySeed)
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
                .costQuotasEnabled(quotas.isEnabled())
                .trustedQuotaBehavior(trustedQuotaBehavior)
                .anonymousTierQuota(quotas.getAnonymous().toConfig())
                .standardTierQuota(quotas.getStandard().toConfig())
                .trustedTierQuota(quotas.getTrusted().toConfig())
                .routeQuotaRules(mappedRoutes)
                .exfiltrationEnabled(exfiltration.isEnabled())
                .exfiltrationWindowSeconds(exfiltration.getWindowSeconds())
                .exfiltrationMaxDistinctResources(exfiltration.getMaxDistinctResources())
                .revokedSessionRetentionSeconds(exfiltration.getRevokedSessionRetentionSeconds())
                .resourceExtractionRules(mappedExtractionRules)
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

    public List<String> getTrustedProxies() {
        return trustedProxies;
    }

    public void setTrustedProxies(List<String> trustedProxies) {
        this.trustedProxies = trustedProxies;
    }

    public int getMaxTrustedProxyHops() {
        return maxTrustedProxyHops;
    }

    public void setMaxTrustedProxyHops(int maxTrustedProxyHops) {
        this.maxTrustedProxyHops = maxTrustedProxyHops;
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

    public List<String> getTrustedRoles() {
        return trustedRoles;
    }

    public void setTrustedRoles(List<String> trustedRoles) {
        this.trustedRoles = trustedRoles;
    }

    public TrustedQuotaBehavior getTrustedQuotaBehavior() {
        return trustedQuotaBehavior;
    }

    public void setTrustedQuotaBehavior(TrustedQuotaBehavior trustedQuotaBehavior) {
        this.trustedQuotaBehavior = trustedQuotaBehavior;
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

    public Quotas getQuotas() {
        return quotas;
    }

    public Exfiltration getExfiltration() {
        return exfiltration;
    }

    public Browser getBrowser() {
        return browser;
    }

    public Form getForm() {
        return form;
    }

    public Ai getAi() {
        return ai;
    }

    public Bola getBola() {
        return bola;
    }

    public ControlPlane getControlPlane() {
        return controlPlane;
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
        private int maxRequests = 150;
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
        private int maxErrors = 25;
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

    public static class Quotas {
        private boolean enabled = true;
        private final TierBucketProperties anonymous = new TierBucketProperties(60, 1.0);
        private final TierBucketProperties standard = new TierBucketProperties(150, 3.0);
        private final TierBucketProperties trusted = new TierBucketProperties(4_000, 200.0);
        private List<RouteRuleProperties> routes = new ArrayList<>();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public TierBucketProperties getAnonymous() {
            return anonymous;
        }

        public TierBucketProperties getStandard() {
            return standard;
        }

        public TierBucketProperties getTrusted() {
            return trusted;
        }

        public List<RouteRuleProperties> getRoutes() {
            return routes;
        }

        public void setRoutes(List<RouteRuleProperties> routes) {
            this.routes = routes;
        }
    }

    public static class TierBucketProperties {
        private int capacity;
        private double refillPerSecond;

        public TierBucketProperties() {
            this(60, 1.0);
        }

        public TierBucketProperties(int capacity, double refillPerSecond) {
            this.capacity = capacity;
            this.refillPerSecond = refillPerSecond;
        }

        public TierQuotaConfig toConfig() {
            return new TierQuotaConfig(capacity, refillPerSecond);
        }

        public int getCapacity() {
            return capacity;
        }

        public void setCapacity(int capacity) {
            this.capacity = capacity;
        }

        public double getRefillPerSecond() {
            return refillPerSecond;
        }

        public void setRefillPerSecond(double refillPerSecond) {
            this.refillPerSecond = refillPerSecond;
        }
    }

    public static class RouteRuleProperties {
        private String name = "route";
        private String method = "*";
        private String pathPrefix = "";
        private int cost = 1;
        private int dedicatedCapacity = 0;
        private double dedicatedRefillPerSecond = 0.0;

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getMethod() {
            return method;
        }

        public void setMethod(String method) {
            this.method = method;
        }

        public String getPathPrefix() {
            return pathPrefix;
        }

        public void setPathPrefix(String pathPrefix) {
            this.pathPrefix = pathPrefix;
        }

        public int getCost() {
            return cost;
        }

        public void setCost(int cost) {
            this.cost = cost;
        }

        public int getDedicatedCapacity() {
            return dedicatedCapacity;
        }

        public void setDedicatedCapacity(int dedicatedCapacity) {
            this.dedicatedCapacity = dedicatedCapacity;
        }

        public double getDedicatedRefillPerSecond() {
            return dedicatedRefillPerSecond;
        }

        public void setDedicatedRefillPerSecond(double dedicatedRefillPerSecond) {
            this.dedicatedRefillPerSecond = dedicatedRefillPerSecond;
        }
    }

    public static class Exfiltration {
        private boolean enabled = true;
        private int windowSeconds = 60;
        private int maxDistinctResources = 30;
        private long revokedSessionRetentionSeconds = 86_400L;
        private List<ResourcePatternProperties> patterns = new ArrayList<>();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public int getWindowSeconds() {
            return windowSeconds;
        }

        public void setWindowSeconds(int windowSeconds) {
            this.windowSeconds = windowSeconds;
        }

        public int getMaxDistinctResources() {
            return maxDistinctResources;
        }

        public void setMaxDistinctResources(int maxDistinctResources) {
            this.maxDistinctResources = maxDistinctResources;
        }

        public long getRevokedSessionRetentionSeconds() {
            return revokedSessionRetentionSeconds;
        }

        public void setRevokedSessionRetentionSeconds(long revokedSessionRetentionSeconds) {
            this.revokedSessionRetentionSeconds = revokedSessionRetentionSeconds;
        }

        public List<ResourcePatternProperties> getPatterns() {
            return patterns;
        }

        public void setPatterns(List<ResourcePatternProperties> patterns) {
            this.patterns = patterns;
        }
    }

    public static class ResourcePatternProperties {
        private String category = "record";
        private String pathRegex = "";

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category;
        }

        public String getPathRegex() {
            return pathRegex;
        }

        public void setPathRegex(String pathRegex) {
            this.pathRegex = pathRegex;
        }
    }

    public static class Browser {
        private boolean blockOffensiveScanners = true;
        private boolean blockCrossSiteMutations = false;
        private List<String> allowedCrossSiteOrigins = new ArrayList<>();

        public boolean isBlockOffensiveScanners() {
            return blockOffensiveScanners;
        }

        public void setBlockOffensiveScanners(boolean blockOffensiveScanners) {
            this.blockOffensiveScanners = blockOffensiveScanners;
        }

        public boolean isBlockCrossSiteMutations() {
            return blockCrossSiteMutations;
        }

        public void setBlockCrossSiteMutations(boolean blockCrossSiteMutations) {
            this.blockCrossSiteMutations = blockCrossSiteMutations;
        }

        public List<String> getAllowedCrossSiteOrigins() {
            return allowedCrossSiteOrigins;
        }

        public void setAllowedCrossSiteOrigins(List<String> allowedCrossSiteOrigins) {
            this.allowedCrossSiteOrigins = allowedCrossSiteOrigins;
        }
    }

    public static class Form {
        private String secretSeed = "";
        private long minFillMillis = 1_200L;
        private long maxTokenAgeMillis = 86_400_000L;
        private boolean requireTimingToken = false;

        public String getSecretSeed() {
            return secretSeed;
        }

        public void setSecretSeed(String secretSeed) {
            this.secretSeed = secretSeed;
        }

        public long getMinFillMillis() {
            return minFillMillis;
        }

        public void setMinFillMillis(long minFillMillis) {
            this.minFillMillis = minFillMillis;
        }

        public long getMaxTokenAgeMillis() {
            return maxTokenAgeMillis;
        }

        public void setMaxTokenAgeMillis(long maxTokenAgeMillis) {
            this.maxTokenAgeMillis = maxTokenAgeMillis;
        }

        public boolean isRequireTimingToken() {
            return requireTimingToken;
        }

        public void setRequireTimingToken(boolean requireTimingToken) {
            this.requireTimingToken = requireTimingToken;
        }
    }

    public static class Ai {
        private int maxPromptChars = 16_000;
        private long inputMicrosPerMillion = 330_000L;
        private long outputMicrosPerMillion = 2_750_000L;
        private long maxActorDailyMicros = 2_000_000L;
        private long maxGlobalDailyMicros = 25_000_000L;

        public int getMaxPromptChars() {
            return maxPromptChars;
        }

        public void setMaxPromptChars(int maxPromptChars) {
            this.maxPromptChars = maxPromptChars;
        }

        public long getInputMicrosPerMillion() {
            return inputMicrosPerMillion;
        }

        public void setInputMicrosPerMillion(long inputMicrosPerMillion) {
            this.inputMicrosPerMillion = inputMicrosPerMillion;
        }

        public long getOutputMicrosPerMillion() {
            return outputMicrosPerMillion;
        }

        public void setOutputMicrosPerMillion(long outputMicrosPerMillion) {
            this.outputMicrosPerMillion = outputMicrosPerMillion;
        }

        public long getMaxActorDailyMicros() {
            return maxActorDailyMicros;
        }

        public void setMaxActorDailyMicros(long maxActorDailyMicros) {
            this.maxActorDailyMicros = maxActorDailyMicros;
        }

        public long getMaxGlobalDailyMicros() {
            return maxGlobalDailyMicros;
        }

        public void setMaxGlobalDailyMicros(long maxGlobalDailyMicros) {
            this.maxGlobalDailyMicros = maxGlobalDailyMicros;
        }
    }

    public static class Bola {
        private boolean enabled = true;
        private int windowSeconds = 60;
        private int maxUnauthorizedOwnershipProbes = 3;
        private int maxDeniedResponseProbes = 5;
        private String opaqueIdSecretSeed = "";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public int getWindowSeconds() {
            return windowSeconds;
        }

        public void setWindowSeconds(int windowSeconds) {
            this.windowSeconds = windowSeconds;
        }

        public int getMaxUnauthorizedOwnershipProbes() {
            return maxUnauthorizedOwnershipProbes;
        }

        public void setMaxUnauthorizedOwnershipProbes(int maxUnauthorizedOwnershipProbes) {
            this.maxUnauthorizedOwnershipProbes = maxUnauthorizedOwnershipProbes;
        }

        public int getMaxDeniedResponseProbes() {
            return maxDeniedResponseProbes;
        }

        public void setMaxDeniedResponseProbes(int maxDeniedResponseProbes) {
            this.maxDeniedResponseProbes = maxDeniedResponseProbes;
        }

        public String getOpaqueIdSecretSeed() {
            return opaqueIdSecretSeed;
        }

        public void setOpaqueIdSecretSeed(String opaqueIdSecretSeed) {
            this.opaqueIdSecretSeed = opaqueIdSecretSeed;
        }
    }

    public static class ControlPlane {
        private String endpointUrl = "";
        private String projectId = "default-saas";
        private String apiKey = "";
        private String hmacSecret = "";
        private boolean allowInsecureHttp = false;
        private boolean requireSignedResponses = false;
        private boolean autoSyncEnabled = true;
        private int syncIntervalSeconds = 30;

        public String getEndpointUrl() {
            return endpointUrl;
        }

        public void setEndpointUrl(String endpointUrl) {
            this.endpointUrl = endpointUrl;
        }

        public String getProjectId() {
            return projectId;
        }

        public void setProjectId(String projectId) {
            this.projectId = projectId;
        }

        public String getApiKey() {
            return apiKey;
        }

        public void setApiKey(String apiKey) {
            this.apiKey = apiKey;
        }

        public String getHmacSecret() {
            return hmacSecret;
        }

        public void setHmacSecret(String hmacSecret) {
            this.hmacSecret = hmacSecret;
        }

        public boolean isAllowInsecureHttp() {
            return allowInsecureHttp;
        }

        public void setAllowInsecureHttp(boolean allowInsecureHttp) {
            this.allowInsecureHttp = allowInsecureHttp;
        }

        public boolean isRequireSignedResponses() {
            return requireSignedResponses;
        }

        public void setRequireSignedResponses(boolean requireSignedResponses) {
            this.requireSignedResponses = requireSignedResponses;
        }

        public boolean isAutoSyncEnabled() {
            return autoSyncEnabled;
        }

        public void setAutoSyncEnabled(boolean autoSyncEnabled) {
            this.autoSyncEnabled = autoSyncEnabled;
        }

        public int getSyncIntervalSeconds() {
            return syncIntervalSeconds;
        }

        public void setSyncIntervalSeconds(int syncIntervalSeconds) {
            this.syncIntervalSeconds = syncIntervalSeconds;
        }
    }
}
