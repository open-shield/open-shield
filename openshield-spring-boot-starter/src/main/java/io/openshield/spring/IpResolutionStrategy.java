package io.openshield.spring;

/**
 * Strategy for extracting the real client IP without allowing header-spoofing bypasses.
 */
public enum IpResolutionStrategy {
    /**
     * Reads the <em>last</em> entry of {@code X-Forwarded-For}.
     * Safe default for Google Cloud Run, GCP Load Balancers, and single-tier reverse proxies
     * that append the verified peer IP at the end of the header.
     */
    RIGHTMOST_FORWARDED_FOR,

    /**
     * Trusts Cloudflare's {@code CF-Connecting-IP} header (use only when Origin Lock is active
     * so attackers cannot bypass Cloudflare and hit the origin directly).
     */
    CLOUDFLARE,

    /**
     * Ignores all proxy headers and uses {@code HttpServletRequest#getRemoteAddr()} directly.
     * Use when the server faces the Internet directly without a trusted reverse proxy.
     */
    DIRECT_REMOTE_ADDR
}
