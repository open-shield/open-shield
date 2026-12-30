package io.openshield.spring;

import io.openshield.core.ShieldEngine;
import io.openshield.core.telemetry.CompromisedSessionHandler;
import io.openshield.core.telemetry.SecurityEventSink;
import jakarta.servlet.DispatcherType;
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

import java.time.Clock;
import java.util.EnumSet;

/**
 * Zero-code Spring Boot Auto-Configuration for OpenShield (Modules 1 &amp; 2 + Session Revocation).
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "openshield", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(OpenShieldProperties.class)
public class OpenShieldAutoConfiguration {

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
        return new TrustedClientIpResolver(properties.getIpStrategy());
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
    public FilterRegistrationBean<OpenShieldFilter> openShieldFilterRegistration(
            ShieldEngine shieldEngine,
            TrustedClientIpResolver ipResolver
    ) {
        FilterRegistrationBean<OpenShieldFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new OpenShieldFilter(shieldEngine, ipResolver));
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

        OpenShieldWebMvcConfiguration(
                ShieldEngine shieldEngine,
                TrustedClientIpResolver ipResolver,
                VerifiedActorResolver actorResolver
        ) {
            this.shieldEngine = shieldEngine;
            this.ipResolver = ipResolver;
            this.actorResolver = actorResolver;
        }

        @Override
        public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(new OpenShieldQuotaInterceptor(shieldEngine, ipResolver, actorResolver))
                    .addPathPatterns("/**")
                    .order(Ordered.HIGHEST_PRECEDENCE + 20);
        }
    }
}
