package io.openshield.core.ai;

import io.openshield.core.BlockReason;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import io.openshield.core.telemetry.SecurityEventType;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Ring 4 Bidirectional In-Process AI Security Pipeline (Input + RAG + Canary + Output/SSE).
 * <p>
 * Combines {@link AiPromptShield}, {@link AiRagSanitizer}, {@link AiCanaryGuard}, and {@link AiOutputRedactor}
 * into a single zero-latency (&lt; 0.5 ms) facade that reports critical AI security events directly to
 * {@link ShieldEngine} and the OpenShield Cloud Control Plane.
 */
public final class AiBidirectionalPipeline {

    public record PreparedPrompt(
            boolean allowed,
            PromptInspectionResult inputInspection,
            AiRagSanitizer.RagSanitizationResult ragResult,
            AiCanaryGuard.CanarySession canarySession
    ) {
    }

    public record ProtectedOutput(
            boolean blockedByCanaryLeak,
            String canaryDetectionMode,
            String finalOutput,
            int piiRedactionsCount,
            Set<AiOutputRedactor.PiiCategory> redactedCategories,
            long redactionMicros
    ) {
    }

    private final AiPromptShield promptShield;
    private final AiRagSanitizer ragSanitizer;
    private final AiCanaryGuard canaryGuard;
    private final AiOutputRedactor outputRedactor;
    private final ShieldEngine shieldEngine;

    public AiBidirectionalPipeline(
            AiPromptShield promptShield,
            AiRagSanitizer ragSanitizer,
            AiCanaryGuard canaryGuard,
            AiOutputRedactor outputRedactor,
            ShieldEngine shieldEngine
    ) {
        this.promptShield = Objects.requireNonNull(promptShield, "promptShield must not be null");
        this.ragSanitizer = Objects.requireNonNull(ragSanitizer, "ragSanitizer must not be null");
        this.canaryGuard = Objects.requireNonNull(canaryGuard, "canaryGuard must not be null");
        this.outputRedactor = Objects.requireNonNull(outputRedactor, "outputRedactor must not be null");
        this.shieldEngine = shieldEngine;
    }

    public static AiBidirectionalPipeline withDefaults(ShieldEngine shieldEngine) {
        return new AiBidirectionalPipeline(
                AiPromptShield.withDefaults(),
                AiRagSanitizer.withDefaults(),
                AiCanaryGuard.withDefaults(),
                AiOutputRedactor.withDefaults(),
                shieldEngine
        );
    }

    /**
     * Inbound phase: inspects user input, sanitizes &amp; isolates RAG chunks, and injects a dynamic Canary Token
     * into the system prompt.
     */
    public PreparedPrompt prepareInbound(
            String systemPrompt,
            String userPrompt,
            List<AiRagSanitizer.RagDocument> ragDocuments,
            ShieldRequestContext telemetryContext
    ) {
        PromptInspectionResult input = promptShield.inspect(userPrompt);
        if (!input.safe()) {
            reportToEngine(
                    telemetryContext,
                    SecurityEventType.AI_PROMPT_INJECTION_BLOCKED,
                    BlockReason.AI_PROMPT_INJECTION,
                    400,
                    "ai-input:" + input.matchedRule()
            );
            return new PreparedPrompt(false, input, null, null);
        }

        AiRagSanitizer.RagSanitizationResult ragResult = null;
        String effectiveSystemPrompt = (systemPrompt == null) ? "" : systemPrompt;
        if (ragDocuments != null && !ragDocuments.isEmpty()) {
            ragResult = ragSanitizer.sanitizeChunks(ragDocuments);
            effectiveSystemPrompt = effectiveSystemPrompt.stripTrailing() + "\n\n" + ragResult.systemDirective();
            if (ragResult.indirectInjectionDetected()) {
                reportToEngine(
                        telemetryContext,
                        SecurityEventType.AI_RAG_INDIRECT_INJECTION_BLOCKED,
                        BlockReason.AI_RAG_INDIRECT_INJECTION,
                        200,
                        "rag-sanitized:" + String.join(",", ragResult.matchedRules())
                );
            }
        }

        AiCanaryGuard.CanarySession canarySession = canaryGuard.injectCanary(effectiveSystemPrompt);
        return new PreparedPrompt(true, input, ragResult, canarySession);
    }

    /**
     * Outbound phase (non-streaming): verifies the LLM did not leak the Canary Token, then redacts PII &amp; secrets.
     */
    public ProtectedOutput protectOutbound(
            String rawLlmOutput,
            String canaryToken,
            ShieldRequestContext telemetryContext
    ) {
        AiCanaryGuard.CanaryInspectionResult canaryCheck = canaryGuard.inspectOutput(rawLlmOutput, canaryToken);
        if (canaryCheck.leaked()) {
            reportToEngine(
                    telemetryContext,
                    SecurityEventType.AI_CANARY_LEAK_DETECTED,
                    BlockReason.AI_CANARY_LEAK,
                    403,
                    "canary-leak:" + canaryCheck.detectionMode()
            );
            return new ProtectedOutput(
                    true,
                    canaryCheck.detectionMode(),
                    canaryCheck.safeOutput(),
                    0,
                    Set.of(),
                    0L
            );
        }

        AiOutputRedactor.RedactionResult redaction = outputRedactor.redact(rawLlmOutput);
        if (redaction.hadRedactions()) {
            reportToEngine(
                    telemetryContext,
                    SecurityEventType.AI_OUTPUT_PII_REDACTED,
                    BlockReason.AI_OUTPUT_PII_REDACTED,
                    200,
                    "pii-redacted:" + redaction.categoriesDetected()
            );
        }
        return new ProtectedOutput(
                false,
                "NONE",
                redaction.redactedText(),
                redaction.totalRedactions(),
                redaction.categoriesDetected(),
                redaction.elapsedMicros()
        );
    }

    /**
     * Outbound phase (SSE Streaming): creates a combined streaming guard that checks for Canary leaks
     * and redacts PII/secrets across chunk boundaries.
     */
    public StreamingOutboundGuard newStreamingOutboundGuard(
            String canaryToken,
            ShieldRequestContext telemetryContext
    ) {
        return new StreamingOutboundGuard(
                canaryGuard.newStreamingInspector(canaryToken),
                outputRedactor.newStreamingRedactor(),
                telemetryContext,
                this
        );
    }

    public static final class StreamingOutboundGuard {
        private final AiCanaryGuard.StreamingCanaryInspector canaryInspector;
        private final AiOutputRedactor.StreamingRedactor redactor;
        private final ShieldRequestContext telemetryContext;
        private final AiBidirectionalPipeline pipeline;
        private boolean canaryTripped;
        private boolean redactionReported;

        StreamingOutboundGuard(
                AiCanaryGuard.StreamingCanaryInspector canaryInspector,
                AiOutputRedactor.StreamingRedactor redactor,
                ShieldRequestContext telemetryContext,
                AiBidirectionalPipeline pipeline
        ) {
            this.canaryInspector = canaryInspector;
            this.redactor = redactor;
            this.telemetryContext = telemetryContext;
            this.pipeline = pipeline;
        }

        public record ChunkResult(boolean streamHaltedByCanary, String safeTextToEmit) {
        }

        public ChunkResult processChunk(String chunk) {
            if (canaryTripped) {
                return new ChunkResult(true, "");
            }
            AiCanaryGuard.CanaryInspectionResult check = canaryInspector.inspectChunk(chunk);
            if (check.leaked()) {
                canaryTripped = true;
                pipeline.reportToEngine(
                        telemetryContext,
                        SecurityEventType.AI_CANARY_LEAK_DETECTED,
                        BlockReason.AI_CANARY_LEAK,
                        403,
                        "canary-stream-leak:" + check.detectionMode()
                );
                return new ChunkResult(true, check.safeOutput());
            }
            String safePrefix = redactor.processChunk(chunk);
            return new ChunkResult(false, safePrefix);
        }

        public String finish() {
            if (canaryTripped) {
                return "";
            }
            String tail = redactor.finish();
            if (!redactionReported && redactor.totalRedactions() > 0) {
                redactionReported = true;
                pipeline.reportToEngine(
                        telemetryContext,
                        SecurityEventType.AI_OUTPUT_PII_REDACTED,
                        BlockReason.AI_OUTPUT_PII_REDACTED,
                        200,
                        "pii-stream-redacted:" + redactor.categoriesDetected()
                );
            }
            return tail;
        }

        public boolean isCanaryTripped() {
            return canaryTripped;
        }

        public int totalRedactions() {
            return redactor.totalRedactions();
        }
    }

    private void reportToEngine(
            ShieldRequestContext context,
            SecurityEventType eventType,
            BlockReason reason,
            int httpStatus,
            String matchedRule
    ) {
        if (shieldEngine == null || context == null) {
            return;
        }
        shieldEngine.reportModuleViolation(
                context,
                eventType,
                reason,
                httpStatus,
                0L,
                false,
                matchedRule
        );
    }
}
