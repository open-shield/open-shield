package io.openshield.core;

import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts a protected record identifier from a request path to measure distinct-record
 * access velocity (Data Loss Prevention / Anti-Exfiltration).
 * <p>
 * Example regex: {@code ^/api/v1/patients/([0-9a-fA-F-]{36})(?:/|$)} extracts the patient UUID
 * so 80 technical calls on the <em>same</em> patient count as 1 resource, whereas scraping 40
 * <em>different</em> patients counts as 40 resources and triggers session revocation!
 */
public final class ResourceExtractionRule {

    private final String category;
    private final Pattern pathPattern;

    public ResourceExtractionRule(String category, String pathRegex) {
        this.category = (category == null || category.isBlank()) ? "record" : category.trim();
        Objects.requireNonNull(pathRegex, "pathRegex must not be null");
        this.pathPattern = Pattern.compile(pathRegex);
        if (this.pathPattern.matcher("").groupCount() < 1) {
            throw new IllegalArgumentException(
                    "ResourceExtractionRule regex must contain at least one capturing group for the resource ID: " + pathRegex);
        }
    }

    public String category() {
        return category;
    }

    public String extractResourceKey(String cleanPath) {
        if (cleanPath == null || cleanPath.isEmpty()) {
            return null;
        }
        Matcher matcher = pathPattern.matcher(cleanPath);
        if (!matcher.find()) {
            return null;
        }
        String id = matcher.group(1);
        if (id == null || id.isBlank()) {
            return null;
        }
        return category + ":" + id.trim().toLowerCase();
    }
}
