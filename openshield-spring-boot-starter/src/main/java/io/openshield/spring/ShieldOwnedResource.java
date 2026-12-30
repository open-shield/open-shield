package io.openshield.spring;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Ring 2B — Declarative BOLA / IDOR Ownership Guard for Spring MVC controllers.
 * <p>
 * Before the annotated handler runs, OpenShield extracts {@link #idParam()} from URI template
 * variables (or query parameters) and verifies ownership against the registered
 * {@link io.openshield.core.bola.ResourceOwnershipResolver} bean.
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface ShieldOwnedResource {

    /** Logical resource category passed to ResourceOwnershipResolver (e.g. "invoice", "patient", "order"). */
    String resourceType();

    /** Path variable or query parameter name carrying the target resource ID. */
    String idParam() default "id";

    /** When true, actors with ActorTier.TRUSTED (e.g. ROLE_ADMIN) bypass per-object ownership checks. */
    boolean allowTrustedBypass() default false;

    /** When true, unauthorized cross-owner probes receive HTTP 404 instead of 403 to hide resource existence. */
    boolean stealthNotFound() default false;
}
