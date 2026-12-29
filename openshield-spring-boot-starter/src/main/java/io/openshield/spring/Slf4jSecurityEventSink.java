package io.openshield.spring;

import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.SecurityEventSink;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default privacy-safe SLF4J event sink.
 * Logs anonymized actor hashes and sanitized paths without exposing PII, IPs, or query parameters.
 */
public class Slf4jSecurityEventSink implements SecurityEventSink {

    private static final Logger log = LoggerFactory.getLogger(Slf4jSecurityEventSink.class);

    @Override
    public void emit(SecurityEvent event) {
        if (event == null) {
            return;
        }
        log.warn(
                "[OpenShield] type={} enforced={} reason={} actor={} method={} path={} strike={} banSec={} rule={}",
                event.type(),
                event.enforced(),
                event.reason(),
                event.actorHash(),
                event.method(),
                event.sanitizedPath(),
                event.strikeCount(),
                event.banDurationSeconds(),
                event.matchedRule()
        );
    }
}
