package io.openshield.core.controlplane;

import io.openshield.core.ShieldMode;

import java.time.Instant;
import java.util.List;

/**
 * Module 5 — Executive GDPR Art. 25/32, NIS2, OWASP API Top-10 &amp; OWASP LLM Top-10 Attestation Report.
 */
public record ComplianceAuditReport(
        String reportId,
        String projectId,
        String sdkVersion,
        Instant generatedAt,
        ShieldMode activeMode,
        int postureScore,
        String postureGrade,
        long totalRequestsEvaluated,
        long totalThreatsFlagged,
        long totalRequestsBlocked,
        boolean selfTestVerified,
        String sha256IntegrityDigest,
        List<ComplianceControlEntry> controls,
        String markdownDocument
) {

    public record ComplianceControlEntry(
            String framework,
            String controlRef,
            String title,
            boolean active,
            String technicalEvidence
    ) {
    }
}
