package io.openshield.spring;

import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Background fleet heartbeat &amp; policy synchronization loop.
 * Starts automatically only when {@code openshield.control-plane.endpoint-url} is configured
 * and {@code openshield.control-plane.auto-sync-enabled=true}.
 */
public class ControlPlaneAutoSyncLifecycle implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(ControlPlaneAutoSyncLifecycle.class);

    private final ControlPlaneManager controlPlaneManager;
    private final boolean autoSyncEnabled;
    private final int syncIntervalSeconds;
    private volatile ScheduledExecutorService scheduler;
    private volatile boolean running = false;

    public ControlPlaneAutoSyncLifecycle(
            ControlPlaneManager controlPlaneManager,
            boolean autoSyncEnabled,
            int syncIntervalSeconds
    ) {
        this.controlPlaneManager = controlPlaneManager;
        this.autoSyncEnabled = autoSyncEnabled;
        this.syncIntervalSeconds = Math.max(5, syncIntervalSeconds);
    }

    @Override
    public synchronized void start() {
        if (running || !autoSyncEnabled || !controlPlaneManager.syncClient().isConfigured()) {
            return;
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "openshield-cloud-sync");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleWithFixedDelay(this::safeSyncTick, 2L, syncIntervalSeconds, TimeUnit.SECONDS);
        running = true;
        log.info(
                "OpenShield Cloud Fleet Sync started (project={}, instance={}, interval={}s)",
                controlPlaneManager.syncClient().projectId(),
                controlPlaneManager.instanceId(),
                syncIntervalSeconds
        );
    }

    private void safeSyncTick() {
        try {
            ControlPlaneSyncClient.SyncOutcome outcome = controlPlaneManager.syncWithCloud();
            if (!outcome.delivered()) {
                log.debug(
                        "OpenShield Cloud heartbeat not delivered (status={}, reason={})",
                        outcome.httpStatus(),
                        outcome.responseBody()
                );
            }
        } catch (Exception ex) {
            log.debug("OpenShield Cloud heartbeat tick failed: {}", ex.getMessage());
        }
    }

    @Override
    public synchronized void stop() {
        running = false;
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }
}
