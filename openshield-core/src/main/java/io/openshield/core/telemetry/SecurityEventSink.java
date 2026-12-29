package io.openshield.core.telemetry;

/**
 * Pluggable non-blocking consumer of {@link SecurityEvent}s.
 * <p>
 * Implementations may log locally (SLF4J) or batch-ship events asynchronously
 * to the OpenShield Cloud Control Plane when an API key is configured.
 */
@FunctionalInterface
public interface SecurityEventSink {

    SecurityEventSink NO_OP = event -> {
    };

    void emit(SecurityEvent event);
}
