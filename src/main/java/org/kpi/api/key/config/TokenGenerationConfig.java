package org.kpi.api.key.config;

public class TokenGenerationConfig {
    private final String issuer;
    private final String signingKey;
    private final long defaultExpirationSeconds;

    public TokenGenerationConfig(String issuer, String signingKey, long defaultExpirationSeconds) {
        this.issuer = issuer;
        this.signingKey = signingKey;
        this.defaultExpirationSeconds = defaultExpirationSeconds;
    }

    public String getIssuer() { return issuer; }
    public String getSigningKey() { return signingKey; }
    public long getDefaultExpirationSeconds() { return defaultExpirationSeconds; }
}
