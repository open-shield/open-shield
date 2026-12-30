package io.openshield.core.form;

/**
 * Result returned by {@link FormShield#verifySubmission(String, String)}.
 */
public record FormVerdict(
        boolean humanLikely,
        FormViolation violation,
        long elapsedMillis
) {
    public static FormVerdict allow(long elapsedMillis) {
        return new FormVerdict(true, FormViolation.NONE, elapsedMillis);
    }

    public static FormVerdict reject(FormViolation violation, long elapsedMillis) {
        return new FormVerdict(false, violation, elapsedMillis);
    }
}
