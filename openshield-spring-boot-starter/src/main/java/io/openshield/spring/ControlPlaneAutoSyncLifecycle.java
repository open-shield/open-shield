package io.openshield.spring;

import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Background fleet heartbeat &amp; policy synchronization loop with event-driven
 * {@code ~1s} anomaly micro-streaming and Cloud-adaptive polling intervals.
 * Starts automatically only when {@code openshield.control-plane.endpoint-url} is configured
 * and {@code openshield.control-plane.auto-sync-enabled=true}.
 */
public class ControlPlaneAutoSyncLifecycle implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(ControlPlaneAutoSyncLifecycle.class);
    private static final long FAST_FLUSH_DEBOUNCE_MILLIS = 1_000L;

    private final ControlPlaneManager controlPlaneManager;
    private final boolean autoSyncEnabled;
    private final int syncIntervalSeconds;
    private final AtomicBoolean fastFlushPending = new AtomicBoolean(false);
    private final AtomicLong lastFlushCompletedAtMillis = new AtomicLong(0L);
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
        running = true;
        controlPlaneManager.engine().onAnomalySignal(this::triggerFastFlush);
        scheduler.schedule(this::adaptivePeriodicTick, 2L, TimeUnit.SECONDS);
        log.info(
                "OpenShield Cloud Fleet Sync started (project={}, instance={}, baseInterval={}s, fastFlush=1s)",
                controlPlaneManager.syncClient().projectId(),
                controlPlaneManager.instanceId(),
                syncIntervalSeconds
        );
    }

    /**
     * Lock-free O(1) anomaly callback invoked from {@code ShieldEngine.emitEvent}.
     * Schedules an out-of-band micro-flush within {@code ~1s} without blocking HTTP request threads.
     */
    void triggerFastFlush() {
        ScheduledExecutorService exec = this.scheduler;
        if (!running || exec == null || exec.isShutdown()) {
            return;
        }
        if (!fastFlushPending.compareAndSet(false, true)) {
            return;
        }
        long elapsed = System.currentTimeMillis() - lastFlushCompletedAtMillis.get();
        long delayMs = (elapsed >= FAST_FLUSH_DEBOUNCE_MILLIS)
                ? 150L
                : Math.max(150L, FAST_FLUSH_DEBOUNCE_MILLIS - elapsed);
        try {
            exec.schedule(() -> {
                fastFlushPending.set(false);
                safeSyncTick();
            }, delayMs, TimeUnit.MILLISECONDS);
        } catch (RuntimeException ignored) {
            fastFlushPending.set(false);
        }
    }

    private void adaptivePeriodicTick() {
        if (!running) {
            return;
        }
        safeSyncTick();
        ScheduledExecutorService exec = this.scheduler;
        if (running && exec != null && !exec.isShutdown()) {
            int nextSec = controlPlaneManager.effectiveSyncIntervalSeconds(syncIntervalSeconds);
            try {
                exec.schedule(this::adaptivePeriodicTick, nextSec, TimeUnit.SECONDS);
            } catch (RuntimeException ignored) {
                // Executor shutting down cleanly
            }
        }
    }

    private void safeSyncTick() {
        try {
            ControlPlaneSyncClient.SyncOutcome outcome = controlPlaneManager.syncWithCloud();
            lastFlushCompletedAtMillis.set(System.currentTimeMillis());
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
        fastFlushPending.set(false);
        controlPlaneManager.engine().onAnomalySignal(null);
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
