package io.openshield.spring;

import io.openshield.core.controlplane.AttackSurfaceAdvisor;
import io.openshield.core.controlplane.ControlPlaneManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Zero-code Spring MVC Attack Surface Scanner.
 * <p>
 * Runs once after all controllers are initialized, introspects every registered
 * {@link RequestMappingHandlerMapping} route, and registers the live endpoint map with
 * {@link ControlPlaneManager} so OpenShield continuously reports configuration &amp; DLP gaps.
 */
public final class SpringAttackSurfaceScanner implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(SpringAttackSurfaceScanner.class);

    private final List<RequestMappingHandlerMapping> handlerMappings;
    private final ControlPlaneManager controlPlaneManager;
    private final boolean bolaEnabled;
    private final boolean hasOwnershipResolver;
    private final boolean blockCrossSiteMutations;

    public SpringAttackSurfaceScanner(
            List<RequestMappingHandlerMapping> handlerMappings,
            ControlPlaneManager controlPlaneManager,
            boolean bolaEnabled,
            boolean hasOwnershipResolver,
            boolean blockCrossSiteMutations
    ) {
        this.handlerMappings = (handlerMappings == null) ? List.of() : List.copyOf(handlerMappings);
        this.controlPlaneManager = controlPlaneManager;
        this.bolaEnabled = bolaEnabled;
        this.hasOwnershipResolver = hasOwnershipResolver;
        this.blockCrossSiteMutations = blockCrossSiteMutations;
    }

    @Override
    public void afterSingletonsInstantiated() {
        List<AttackSurfaceAdvisor.DiscoveredEndpoint> discovered = new ArrayList<>();
        for (RequestMappingHandlerMapping mapping : handlerMappings) {
            if (mapping == null) {
                continue;
            }
            for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : mapping.getHandlerMethods().entrySet()) {
                RequestMappingInfo info = entry.getKey();
                Set<String> patterns = info.getPatternValues();
                if (patterns.isEmpty()) {
                    continue;
                }
                Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
                for (String pattern : patterns) {
                    if (methods.isEmpty()) {
                        discovered.add(new AttackSurfaceAdvisor.DiscoveredEndpoint("GET", pattern));
                    } else {
                        for (RequestMethod m : methods) {
                            discovered.add(new AttackSurfaceAdvisor.DiscoveredEndpoint(m.name(), pattern));
                        }
                    }
                }
            }
        }

        controlPlaneManager.registerAttackSurface(
                discovered,
                bolaEnabled,
                hasOwnershipResolver,
                blockCrossSiteMutations
        );
        int gapCount = controlPlaneManager.evaluateGapFindings().size();
        log.info("[OpenShield] Attack Surface scan complete: {} endpoints inspected, {} security gap finding(s)",
                discovered.size(), gapCount);
    }
}
