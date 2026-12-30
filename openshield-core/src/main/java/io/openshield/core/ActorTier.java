package io.openshield.core;

/**
 * Cryptographically verified privilege tier of the caller.
 */
public enum ActorTier {
    /**
     * Unauthenticated visitor (keyed by client IP).
     */
    ANONYMOUS,

    /**
     * Standard authenticated user (e.g., patient or free-tier SaaS customer; keyed by user ID).
     */
    STANDARD,

    /**
     * Verified high-trust professional or staff role (e.g., ROLE_DOCTOR, ROLE_ADMIN, Enterprise tier).
     * Immune to shared-IP NAT quarantines and enumeration bans.
     */
    TRUSTED
}
