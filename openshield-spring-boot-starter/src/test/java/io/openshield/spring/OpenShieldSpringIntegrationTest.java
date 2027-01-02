package io.openshield.spring;

import io.openshield.core.ShieldEngine;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.HandlerMethod;

import java.lang.reflect.Method;
import java.security.Principal;

import static org.junit.jupiter.api.Assertions.*;

class OpenShieldSpringIntegrationTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(OpenShieldAutoConfiguration.class));

    @Test
    void autoConfigurationRegistersBeansAndDefeatsXForwardedForHeaderSpoofing() {
        contextRunner
                .withPropertyValues(
                        "openshield.honeypot.extra-paths[0]=/internal-canary",
                        "openshield.ip-strategy=rightmost_forwarded_for"
                )
                .run(context -> {
                    assertTrue(context.containsBean("openShieldEngine"));
                    assertTrue(context.containsBean("openShieldFilterRegistration"));

                    @SuppressWarnings("unchecked")
                    FilterRegistrationBean<OpenShieldFilter> reg =
                            context.getBean("openShieldFilterRegistration", FilterRegistrationBean.class);
                    OpenShieldFilter filter = reg.getFilter();

                    // 1. Attacker hits custom honeypot /internal-canary while spoofing X-Forwarded-For: 1.1.1.1
                    // Cloud Run appends the real peer IP (203.0.113.99) as the rightmost hop.
                    MockHttpServletRequest trapReq = new MockHttpServletRequest("GET", "/internal-canary");
                    trapReq.addHeader("X-Forwarded-For", "1.1.1.1, 203.0.113.99");
                    MockHttpServletResponse trapRes = new MockHttpServletResponse();

                    boolean[] controllerReached = {false};
                    FilterChain chain = (req, res) -> controllerReached[0] = true;

                    filter.doFilter(trapReq, trapRes, chain);

                    assertFalse(controllerReached[0], "Honeypot request must never reach downstream controllers");
                    assertEquals(403, trapRes.getStatus());
                    assertTrue(trapRes.getContentType().startsWith("application/problem+json"));
                    assertNotNull(trapRes.getHeader("Retry-After"));
                    assertTrue(trapRes.getContentAsString().contains("\"reason\":\"HONEYPOT_TRAP\""));

                    // 2. Attacker rotates their forged leftmost X-Forwarded-For IP to 8.8.8.8 on a valid route
                    MockHttpServletRequest spoofedFollowUp = new MockHttpServletRequest("GET", "/api/v1/public/doctors");
                    spoofedFollowUp.addHeader("X-Forwarded-For", "8.8.8.8, 203.0.113.99");
                    MockHttpServletResponse followUpRes = new MockHttpServletResponse();

                    filter.doFilter(spoofedFollowUp, followUpRes, chain);

                    assertFalse(controllerReached[0], "Spoofing leftmost X-Forwarded-For must NOT bypass quarantine");
                    assertEquals(403, followUpRes.getStatus());
                    assertTrue(followUpRes.getContentAsString().contains("\"reason\":\"QUARANTINED\""));

                    // 3. Admin can manually pardon the IP via ShieldEngine bean
                    ShieldEngine engine = context.getBean(ShieldEngine.class);
                    engine.pardonIp("203.0.113.99");

                    MockHttpServletResponse pardonedRes = new MockHttpServletResponse();
                    filter.doFilter(spoofedFollowUp, pardonedRes, chain);
                    assertTrue(controllerReached[0], "Pardoned IP should reach controller normally");
                });
    }

    @Test
    void observeModeTagsHeaderAndAllowsControllerExecution() {
        contextRunner
                .withPropertyValues("openshield.mode=observe")
                .run(context -> {
                    @SuppressWarnings("unchecked")
                    FilterRegistrationBean<OpenShieldFilter> reg =
                            context.getBean("openShieldFilterRegistration", FilterRegistrationBean.class);
                    OpenShieldFilter filter = reg.getFilter();

                    MockHttpServletRequest req = new MockHttpServletRequest("GET", "/.env");
                    req.setRemoteAddr("198.51.100.12");
                    MockHttpServletResponse res = new MockHttpServletResponse();

                    boolean[] reached = {false};
                    filter.doFilter(req, res, (r, s) -> reached[0] = true);

                    assertTrue(reached[0], "Controller must execute in OBSERVE mode");
                    assertEquals("HONEYPOT_TRAP", res.getHeader(OpenShieldFilter.HEADER_SHIELD_OBSERVED));
                });
    }

    @RestController
    static class SampleAiController {
        @ShieldQuota(name = "ai-generate", cost = 40)
        @PostMapping("/api/v1/ai/generate")
        public String generate() {
            return "ok";
        }
    }

    @Test
    void shieldQuotaInterceptorThrottlesStandardUsersButNeverBlocksTrustedDoctors() throws Exception {
        contextRunner
                .withPropertyValues(
                        "openshield.mode=enforce",
                        "openshield.quotas.standard.capacity=60",
                        "openshield.quotas.standard.refill-per-second=1.0",
                        "openshield.quotas.trusted.capacity=60",
                        "openshield.quotas.trusted.refill-per-second=1.0",
                        "openshield.trusted-quota-behavior=alert_only"
                )
                .run(context -> {
                    ShieldEngine engine = context.getBean(ShieldEngine.class);
                    TrustedClientIpResolver ipResolver = context.getBean(TrustedClientIpResolver.class);
                    VerifiedActorResolver actorResolver = context.getBean(VerifiedActorResolver.class);
                    OpenShieldQuotaInterceptor interceptor =
                            new OpenShieldQuotaInterceptor(engine, ipResolver, actorResolver);

                    Method method = SampleAiController.class.getMethod("generate");
                    HandlerMethod handlerMethod = new HandlerMethod(new SampleAiController(), method);

                    // 1. Standard patient user can call cost=40 once (60 -> 20), 2nd call gets 429
                    Principal patientPrincipal = () -> "patient-uuid-1";
                    MockHttpServletRequest pReq1 = new MockHttpServletRequest("POST", "/api/v1/ai/generate");
                    pReq1.setUserPrincipal(patientPrincipal);
                    MockHttpServletResponse pRes1 = new MockHttpServletResponse();
                    assertTrue(interceptor.preHandle(pReq1, pRes1, handlerMethod));
                    assertEquals("20", pRes1.getHeader("X-RateLimit-Remaining"));

                    MockHttpServletRequest pReq2 = new MockHttpServletRequest("POST", "/api/v1/ai/generate");
                    pReq2.setUserPrincipal(patientPrincipal);
                    MockHttpServletResponse pRes2 = new MockHttpServletResponse();
                    assertFalse(interceptor.preHandle(pReq2, pRes2, handlerMethod));
                    assertEquals(429, pRes2.getStatus());
                    assertTrue(pRes2.getContentAsString().contains("COST_QUOTA_EXCEEDED"));

                    // 2. Trusted ROLE_DOCTOR is NEVER blocked even after exhausting capacity!
                    for (int i = 0; i < 5; i++) {
                        MockHttpServletRequest dReq = new MockHttpServletRequest("POST", "/api/v1/ai/generate");
                        dReq.setUserPrincipal(() -> "doctor-uuid-7");
                        dReq.addUserRole("ROLE_DOCTOR");
                        MockHttpServletResponse dRes = new MockHttpServletResponse();
                        assertTrue(interceptor.preHandle(dReq, dRes, handlerMethod),
                                "Verified ROLE_DOCTOR must never be blocked by quota interceptor");
                    }
                });
    }

    @Test
    void enforcesProxyTrustCidrPeelingPortStrippingAndRejectsDirectUntrustedXffSpoofing() {
        contextRunner
                .withPropertyValues(
                        "openshield.ip-strategy=rightmost_forwarded_for",
                        "openshield.trusted-proxies[0]=10.0.0.0/8",
                        "openshield.trusted-proxies[1]=127.0.0.0/8",
                        "openshield.max-trusted-proxy-hops=2"
                )
                .run(context -> {
                    TrustedClientIpResolver resolver = context.getBean(TrustedClientIpResolver.class);

                    // 1. Direct untrusted public peer forging X-Forwarded-For -> XFF ignored!
                    MockHttpServletRequest directSpoof = new MockHttpServletRequest("GET", "/api/v1/public");
                    directSpoof.setRemoteAddr("198.51.100.200");
                    directSpoof.addHeader("X-Forwarded-For", "1.1.1.1, 8.8.8.8");
                    assertEquals("198.51.100.200", resolver.resolve(directSpoof));

                    // 2. Multi-proxy chain (Client 203.0.113.42:54321 -> Edge LB -> K8s Ingress 10.244.0.9 -> Tomcat 10.244.0.10)
                    MockHttpServletRequest k8sReq = new MockHttpServletRequest("GET", "/api/v1/public");
                    k8sReq.setRemoteAddr("10.244.0.10");
                    k8sReq.addHeader("X-Forwarded-For", "1.1.1.1, 203.0.113.42:54321, 10.244.0.9");
                    assertEquals("203.0.113.42", resolver.resolve(k8sReq));
                });
    }
}
