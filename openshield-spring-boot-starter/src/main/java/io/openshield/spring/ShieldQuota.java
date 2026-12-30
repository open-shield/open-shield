package io.openshield.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Assigns an explicit Token-Bucket cost to a Spring MVC controller or endpoint method.
 * <p>
 * Example:
 * <pre>{@code
 * @ShieldQuota(name = "ai-generation", cost = 30)
 * @PostMapping("/api/v1/ai/generate")
 * public AiResponse generate(...) { ... }
 * }</pre>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface ShieldQuota {

    /**
     * Logical name of the operation for security telemetry and rules.
     */
    String name() default "";

    /**
     * Number of tokens consumed per call from the caller's tier Token Bucket.
     */
    int cost() default 1;
}
