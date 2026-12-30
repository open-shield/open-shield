package io.openshield.spring;

import io.openshield.core.ActorTier;
import jakarta.servlet.http.HttpServletRequest;

import java.lang.reflect.Method;
import java.security.Principal;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Resolves the caller's verified {@link ActorTier} and user identifier after authentication
 * without requiring a hard compile-time dependency on Spring Security classes.
 */
public class VerifiedActorResolver {

    private final Set<String> normalizedTrustedRoles;

    public VerifiedActorResolver(List<String> configuredTrustedRoles) {
        Set<String> roles = new HashSet<>();
        if (configuredTrustedRoles != null) {
            for (String role : configuredTrustedRoles) {
                if (role != null && !role.isBlank()) {
                    String upper = role.trim().toUpperCase(Locale.ROOT);
                    roles.add(upper);
                    if (upper.startsWith("ROLE_")) {
                        roles.add(upper.substring("ROLE_".length()));
                    } else {
                        roles.add("ROLE_" + upper);
                    }
                }
            }
        }
        this.normalizedTrustedRoles = Set.copyOf(roles);
    }

    public record ResolvedActor(String actorId, ActorTier tier) {
    }

    public ResolvedActor resolve(HttpServletRequest request) {
        if (request == null) {
            return new ResolvedActor(null, ActorTier.ANONYMOUS);
        }
        Principal principal = request.getUserPrincipal();
        if (principal == null || isAnonymousPrincipal(principal)) {
            return new ResolvedActor(null, ActorTier.ANONYMOUS);
        }

        String actorId = principal.getName();
        if (actorId == null || actorId.isBlank() || "anonymousUser".equalsIgnoreCase(actorId)) {
            return new ResolvedActor(null, ActorTier.ANONYMOUS);
        }

        if (hasAnyTrustedRole(request, principal)) {
            return new ResolvedActor(actorId, ActorTier.TRUSTED);
        }
        return new ResolvedActor(actorId, ActorTier.STANDARD);
    }

    private boolean hasAnyTrustedRole(HttpServletRequest request, Principal principal) {
        if (normalizedTrustedRoles.isEmpty()) {
            return false;
        }
        for (String role : normalizedTrustedRoles) {
            try {
                if (request.isUserInRole(role)) {
                    return true;
                }
            } catch (RuntimeException ignored) {
                // Fall through to reflective authority inspection.
            }
        }
        // Fallback for standalone MockMvc / custom Authentication principals without servlet wrapper
        try {
            Method getAuthorities = principal.getClass().getMethod("getAuthorities");
            Object authoritiesObj = getAuthorities.invoke(principal);
            if (authoritiesObj instanceof Collection<?> authorities) {
                for (Object auth : authorities) {
                    if (auth != null) {
                        String granted = extractAuthorityName(auth);
                        if (granted != null && normalizedTrustedRoles.contains(granted.toUpperCase(Locale.ROOT))) {
                            return true;
                        }
                    }
                }
            }
        } catch (ReflectiveOperationException ignored) {
            // Standard non-Spring-Security Principal; request.isUserInRole already checked.
        }
        return false;
    }

    private static String extractAuthorityName(Object grantedAuthority) {
        try {
            Method getAuthority = grantedAuthority.getClass().getMethod("getAuthority");
            Object val = getAuthority.invoke(grantedAuthority);
            return (val != null) ? val.toString() : null;
        } catch (ReflectiveOperationException e) {
            return grantedAuthority.toString();
        }
    }

    private static boolean isAnonymousPrincipal(Principal principal) {
        String className = principal.getClass().getSimpleName();
        return className.contains("AnonymousAuthenticationToken");
    }
}
