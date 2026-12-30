package io.openshield.spring;

import io.openshield.core.telemetry.CompromisedSessionEvent;
import io.openshield.core.telemetry.CompromisedSessionHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default {@link CompromisedSessionHandler} logging high-priority session compromise alerts.
 * Applications can register a custom {@code CompromisedSessionHandler} bean to additionally
 * invoke IdP global sign-out and dispatch user/admin security alert emails.
 */
public class Slf4jCompromisedSessionHandler implements CompromisedSessionHandler {

    private static final Logger log = LoggerFactory.getLogger(Slf4jCompromisedSessionHandler.class);

    @Override
    public void onSessionCompromised(CompromisedSessionEvent event) {
        if (event == null) {
            return;
        }
        log.error(
                "[OpenShield:SESSION_COMPROMISED] actorId={} tier={} reason={} distinctResources={} revoked={} actorHash={} path={} rule={}",
                event.actorId(),
                event.actorTier(),
                event.triggerReason(),
                event.distinctResourcesAccessed(),
                event.sessionRevoked(),
                event.actorHash(),
                event.sanitizedPath(),
                event.matchedRule()
        );
    }
}
