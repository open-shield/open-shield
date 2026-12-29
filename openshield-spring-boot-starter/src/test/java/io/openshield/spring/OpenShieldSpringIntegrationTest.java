package io.openshield.spring;

import io.openshield.core.ShieldEngine;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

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
}
