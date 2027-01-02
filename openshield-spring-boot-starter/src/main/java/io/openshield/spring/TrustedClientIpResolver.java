package io.openshield.spring;

import io.openshield.core.privacy.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;

import java.util.List;

/**
 * Extracts the caller's IP address using CIDR-aware trusted-proxy verification,
 * port stripping, and dual-stack canonicalization via {@link ClientIpResolver}.
 */
public class TrustedClientIpResolver {

    private final ClientIpResolver delegate;

    public TrustedClientIpResolver(IpResolutionStrategy strategy) {
        this(strategy, null, 2);
    }

    public TrustedClientIpResolver(
            IpResolutionStrategy strategy,
            List<String> trustedProxies,
            int maxTrustedProxyHops
    ) {
        IpResolutionStrategy effective = (strategy == null)
                ? IpResolutionStrategy.RIGHTMOST_FORWARDED_FOR
                : strategy;
        ClientIpResolver.Strategy coreStrategy = switch (effective) {
            case CLOUDFLARE -> ClientIpResolver.Strategy.CLOUDFLARE;
            case DIRECT_REMOTE_ADDR -> ClientIpResolver.Strategy.DIRECT;
            case RIGHTMOST_FORWARDED_FOR -> ClientIpResolver.Strategy.RIGHTMOST_FORWARDED_FOR;
        };
        this.delegate = new ClientIpResolver(coreStrategy, trustedProxies, maxTrustedProxyHops);
    }

    public String resolve(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        return delegate.resolve(
                request.getHeader("X-Forwarded-For"),
                request.getHeader("CF-Connecting-IP"),
                request.getRemoteAddr()
        );
    }

    public boolean isUsingDefaultTrustedProxies() {
        return delegate.isUsingDefaultTrustedProxies();
    }

    public long invalidPeerFallbacks() {
        return delegate.invalidPeerFallbacks();
    }

    public long trustedProxyMatches() {
        return delegate.trustedProxyMatches();
    }

    public ClientIpResolver coreResolver() {
        return delegate;
    }
}
