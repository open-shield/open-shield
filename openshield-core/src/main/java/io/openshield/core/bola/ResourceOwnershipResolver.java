package io.openshield.core.bola;

/**
 * Ring 2B — Pluggable ownership verifier for declarative BOLA / IDOR protection
 * ({@code @ShieldOwnedResource}).
 * <p>
 * Return {@code true} strictly when {@code actorId} is authorized to access
 * {@code resourceId} of type {@code resourceType}. Returning {@code false} or throwing
 * fails closed.
 */
@FunctionalInterface
public interface ResourceOwnershipResolver {

    boolean isOwner(String actorId, String resourceType, String resourceId);
}
