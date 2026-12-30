package io.openshield.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a Spring MVC controller or method as accessing a sensitive individual record
 * (e.g., a patient chart, financial file, or customer dossier) so OpenShield tracks
 * distinct-record access velocity and stops automated session-hijack exfiltration.
 *
 * <pre>{@code
 * @ShieldProtectedResource(category = "patient", pathVariable = "patientId")
 * @GetMapping("/api/v1/patients/{patientId}")
 * public PatientDto getPatient(@PathVariable UUID patientId) { ... }
 * }</pre>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface ShieldProtectedResource {

    /**
     * Logical record category (e.g. "patient", "invoice", "dossier").
     */
    String category() default "record";

    /**
     * Spring MVC {@code @PathVariable} name identifying the individual record (e.g. "patientId").
     */
    String pathVariable();
}
