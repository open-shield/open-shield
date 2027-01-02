package io.openshield.spring;

import io.openshield.core.ShieldEngine;
import io.openshield.core.ai.AiBidirectionalPipeline;
import io.openshield.core.ai.AiCanaryGuard;
import io.openshield.core.ai.AiOutputRedactor;
import io.openshield.core.ai.AiPromptShield;
import io.openshield.core.ai.AiRagSanitizer;
import io.openshield.core.ai.AiWalletShield;
import io.openshield.core.bola.BolaGuard;
import io.openshield.core.bola.OpaqueIdSigner;
import io.openshield.core.bola.ResourceOwnershipResolver;
import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import io.openshield.core.form.BrowserSignalInspector;
import io.openshield.core.form.FormShield;
import io.openshield.core.telemetry.CompromisedSessionHandler;
import io.openshield.core.telemetry.SecurityEventSink;
import jakarta.servlet.DispatcherType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.time.Clock;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

/**
 * Zero-code Spring Boot Auto-Configuration for OpenShield (Modules 1 &amp; 2 + Session Revocation).
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "openshield", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(OpenShieldProperties.class)
public class OpenShieldAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(OpenShieldAutoConfiguration.class);
    public static final int FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 20;

    @Bean
    @ConditionalOnMissingBean(SecurityEventSink.class)
    public SecurityEventSink openShieldSecurityEventSink() {
        return new Slf4jSecurityEventSink();
    }

    @Bean
    @ConditionalOnMissingBean(CompromisedSessionHandler.class)
    public CompromisedSessionHandler openShieldCompromisedSessionHandler() {
        return new Slf4jCompromisedSessionHandler();
    }

    @Bean
    @ConditionalOnMissingBean(TrustedClientIpResolver.class)
    public TrustedClientIpResolver openShieldClientIpResolver(OpenShieldProperties properties) {
        TrustedClientIpResolver resolver = new TrustedClientIpResolver(
                properties.getIpStrategy(),
                properties.getTrustedProxies(),
                properties.getMaxTrustedProxyHops()
        );
        if (properties.getIpStrategy() != IpResolutionStrategy.DIRECT_REMOTE_ADDR
                && resolver.isUsingDefaultTrustedProxies()) {
            log.info(
                    "[OpenShield] Client IP resolver is using default RFC 1918/loopback/link-local/CGNAT trusted-proxy CIDRs (strategy={}, maxHops={}). "
                            + "In multi-tenant VPC or Kubernetes clusters, configure explicit openshield.trusted-proxies CIDRs for your ingress/load balancer.",
                    properties.getIpStrategy(),
                    properties.getMaxTrustedProxyHops()
            );
        }
        return resolver;
    }

    @Bean
    @ConditionalOnMissingBean(VerifiedActorResolver.class)
    public VerifiedActorResolver openShieldVerifiedActorResolver(OpenShieldProperties properties) {
        return new VerifiedActorResolver(properties.getTrustedRoles());
    }

    @Bean
    @ConditionalOnMissingBean(ShieldEngine.class)
    public ShieldEngine openShieldEngine(
            OpenShieldProperties properties,
            SecurityEventSink eventSink,
            CompromisedSessionHandler compromisedSessionHandler
    ) {
        return new ShieldEngine(
                properties.toShieldConfig(),
                eventSink,
                compromisedSessionHandler,
                Clock.systemUTC()
        );
    }

    @Bean
    @ConditionalOnMissingBean(FormShield.class)
    public FormShield openShieldFormShield(OpenShieldProperties properties) {
        OpenShieldProperties.Form f = properties.getForm();
        return new FormShield(
                f.getSecretSeed(),
                f.getMinFillMillis(),
                f.getMaxTokenAgeMillis(),
                f.isRequireTimingToken(),
                Clock.systemUTC()
        );
    }

    @Bean
    @ConditionalOnMissingBean(AiPromptShield.class)
    public AiPromptShield openShieldAiPromptShield(OpenShieldProperties properties) {
        return new AiPromptShield(properties.getAi().getMaxPromptChars());
    }

    @Bean
    @ConditionalOnMissingBean(AiOutputRedactor.class)
    public AiOutputRedactor openShieldAiOutputRedactor() {
        return AiOutputRedactor.withDefaults();
    }

    @Bean
    @ConditionalOnMissingBean(AiRagSanitizer.class)
    public AiRagSanitizer openShieldAiRagSanitizer() {
        return AiRagSanitizer.withDefaults();
    }

    @Bean
    @ConditionalOnMissingBean(AiCanaryGuard.class)
    public AiCanaryGuard openShieldAiCanaryGuard() {
        return AiCanaryGuard.withDefaults();
    }

    @Bean
    @ConditionalOnMissingBean(AiBidirectionalPipeline.class)
    public AiBidirectionalPipeline openShieldAiBidirectionalPipeline(
            AiPromptShield promptShield,
            AiRagSanitizer ragSanitizer,
            AiCanaryGuard canaryGuard,
            AiOutputRedactor outputRedactor,
            ShieldEngine shieldEngine
    ) {
        return new AiBidirectionalPipeline(
                promptShield,
                ragSanitizer,
                canaryGuard,
                outputRedactor,
                shieldEngine
        );
    }

    @Bean
    @ConditionalOnMissingBean(AiWalletShield.class)
    public AiWalletShield openShieldAiWalletShield(OpenShieldProperties properties) {
        OpenShieldProperties.Ai ai = properties.getAi();
        return new AiWalletShield(
                ai.getInputMicrosPerMillion(),
                ai.getOutputMicrosPerMillion(),
                ai.getMaxActorDailyMicros(),
                ai.getMaxGlobalDailyMicros(),
                properties.getMaxTrackedActors(),
                Clock.systemUTC()
        );
    }

    @Bean
    @ConditionalOnMissingBean(OpaqueIdSigner.class)
    public OpaqueIdSigner openShieldOpaqueIdSigner(OpenShieldProperties properties) {
        return new OpaqueIdSigner(properties.getBola().getOpaqueIdSecretSeed());
    }

    @Bean
    @ConditionalOnMissingBean(BolaGuard.class)
    public BolaGuard openShieldBolaGuard(
            ShieldEngine shieldEngine,
            Optional<ResourceOwnershipResolver> ownershipResolver,
            OpenShieldProperties properties
    ) {
        OpenShieldProperties.Bola bola = properties.getBola();
        return new BolaGuard(
                shieldEngine,
                ownershipResolver.orElse(null),
                bola.getWindowSeconds(),
                bola.getMaxUnauthorizedOwnershipProbes(),
                bola.getMaxDeniedResponseProbes(),
                properties.getMaxTrackedActors(),
                Clock.systemUTC()
        );
    }

    @Bean
    @ConditionalOnMissingBean(ControlPlaneSyncClient.class)
    public ControlPlaneSyncClient openShieldControlPlaneSyncClient(OpenShieldProperties properties) {
        OpenShieldProperties.ControlPlane cp = properties.getControlPlane();
        return new ControlPlaneSyncClient(
                cp.getEndpointUrl(),
                cp.getProjectId(),
                cp.getApiKey(),
                cp.getHmacSecret(),
                cp.isAllowInsecureHttp(),
                cp.isRequireSignedResponses()
        );
    }

    @Bean
    @ConditionalOnMissingBean(ControlPlaneManager.class)
    public ControlPlaneManager openShieldControlPlaneManager(
            ShieldEngine shieldEngine,
            AiWalletShield aiWalletShield,
            ControlPlaneSyncClient syncClient,
            OpenShieldProperties properties
    ) {
        return new ControlPlaneManager(
                shieldEngine,
                aiWalletShield,
                syncClient,
                properties.getBrowser().isBlockOffensiveScanners(),
                Clock.systemUTC()
        );
    }

    @Bean
    @ConditionalOnMissingBean(ControlPlaneAutoSyncLifecycle.class)
    public ControlPlaneAutoSyncLifecycle openShieldControlPlaneAutoSyncLifecycle(
            ControlPlaneManager controlPlaneManager,
            OpenShieldProperties properties
    ) {
        OpenShieldProperties.ControlPlane cp = properties.getControlPlane();
        return new ControlPlaneAutoSyncLifecycle(
                controlPlaneManager,
                cp.isAutoSyncEnabled(),
                cp.getSyncIntervalSeconds()
        );
    }

    @Bean
    @ConditionalOnClass(RequestMappingHandlerMapping.class)
    @ConditionalOnMissingBean(SpringAttackSurfaceScanner.class)
    public SpringAttackSurfaceScanner openShieldAttackSurfaceScanner(
            List<RequestMappingHandlerMapping> handlerMappings,
            ControlPlaneManager controlPlaneManager,
            Optional<ResourceOwnershipResolver> ownershipResolver,
            OpenShieldProperties properties
    ) {
        return new SpringAttackSurfaceScanner(
                handlerMappings,
                controlPlaneManager,
                properties.getBola().isEnabled(),
                ownershipResolver.isPresent(),
                properties.getBrowser().isBlockCrossSiteMutations()
        );
    }

    @Bean
    public FilterRegistrationBean<OpenShieldFilter> openShieldFilterRegistration(
            ShieldEngine shieldEngine,
            TrustedClientIpResolver ipResolver,
            OpenShieldProperties properties
    ) {
        OpenShieldProperties.Browser b = properties.getBrowser();
        BrowserSignalInspector inspector = new BrowserSignalInspector(
                new LinkedHashSet<>(b.getAllowedCrossSiteOrigins()),
                null
        );
        FilterRegistrationBean<OpenShieldFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new OpenShieldFilter(
                shieldEngine,
                ipResolver,
                inspector,
                b.isBlockOffensiveScanners(),
                b.isBlockCrossSiteMutations()
        ));
        registration.setName("openShieldFilter");
        registration.setOrder(FILTER_ORDER);
        registration.setDispatcherTypes(EnumSet.of(DispatcherType.REQUEST));
        registration.addUrlPatterns("/*");
        return registration;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HandlerInterceptor.class)
    static class OpenShieldWebMvcConfiguration implements WebMvcConfigurer {

        private final ShieldEngine shieldEngine;
        private final TrustedClientIpResolver ipResolver;
        private final VerifiedActorResolver actorResolver;
        private final BolaGuard bolaGuard;
        private final boolean bolaEnabled;

        OpenShieldWebMvcConfiguration(
                ShieldEngine shieldEngine,
                TrustedClientIpResolver ipResolver,
                VerifiedActorResolver actorResolver,
                BolaGuard bolaGuard,
                OpenShieldProperties properties
        ) {
            this.shieldEngine = shieldEngine;
            this.ipResolver = ipResolver;
            this.actorResolver = actorResolver;
            this.bolaGuard = bolaGuard;
            this.bolaEnabled = properties.getBola().isEnabled();
        }

        @Override
        public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(new OpenShieldQuotaInterceptor(
                            shieldEngine,
                            ipResolver,
                            actorResolver,
                            bolaEnabled ? bolaGuard : null
                    ))
                    .addPathPatterns("/**")
                    .order(Ordered.HIGHEST_PRECEDENCE + 20);
        }
    }
}
