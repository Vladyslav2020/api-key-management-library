package org.kpi.api.key.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SignatureException;
import org.kpi.api.key.config.TokenGenerationConfig;
import org.kpi.api.key.storage.KeyStorageException;
import org.kpi.api.key.storage.KeyStorageProvider;

import java.security.PublicKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class TokenVerificationService {
    private final TokenGenerationConfig config;
    private final KeyIdStoreService keyIdStoreService;
    private final KeyStorageProvider keyStorageProvider;
    private final TokenRevocationService tokenRevocationService;
    private final Map<String, PublicKey> keyCache = new HashMap<>();

    public TokenVerificationService(TokenGenerationConfig config,
                                    KeyIdStoreService keyIdStoreService,
                                    KeyStorageProvider keyStorageProvider,
                                    TokenRevocationService tokenRevocationService) {
        this.config = config;
        this.keyIdStoreService = keyIdStoreService;
        this.keyStorageProvider = keyStorageProvider;
        this.tokenRevocationService = tokenRevocationService;
    }

    public TokenValidationResult validateToken(String token) {
        try {
            String keyId = extractKeyIdFromToken(token);
            if (keyId == null) {
                return TokenValidationResult.invalid("Missing key ID in token header");
            }

            PublicKey publicKey = getPublicKey(keyId);
            if (publicKey == null) {
                return TokenValidationResult.invalid("Invalid key ID: " + keyId);
            }

            Jws<Claims> jws = Jwts.parser()
                    .verifyWith(publicKey)
                    .build()
                    .parseSignedClaims(token);

            Claims claims = jws.getBody();

            String issuer = claims.getIssuer();
            if (!config.getIssuer().equals(issuer)) {
                return TokenValidationResult.invalid("Invalid token issuer");
            }

            if (claims.getSubject() == null || claims.getAudience() == null ||
                    claims.getIssuedAt() == null || claims.getExpiration() == null ||
                    claims.getId() == null) {
                return TokenValidationResult.invalid("Missing required claims");
            }

            @SuppressWarnings("unchecked")
            Map<String, Object> pop = claims.get("pop", Map.class);
            if (pop == null || !pop.containsKey("alg")) {
                return TokenValidationResult.invalid("Invalid pop object");
            }

            Long tokenRevEpoch = claims.get("rev_epoch", Long.class);
            Long tokenRevIndex = claims.get("rev_index", Long.class);

            if (tokenRevEpoch == null || tokenRevIndex == null) {
                return TokenValidationResult.invalid("Missing revocation epoch or index");
            }

            String jti = claims.getId();
            if (tokenRevocationService.isTokenRevokedOptimized(jti, tokenRevEpoch, tokenRevIndex)) {
                return TokenValidationResult.revoked("Token has been explicitly revoked");
            }

            return TokenValidationResult.valid(claims);
        } catch (ExpiredJwtException e) {
            return TokenValidationResult.invalid("Token has expired");
        } catch (SignatureException e) {
            return TokenValidationResult.invalid("Invalid token signature");
        } catch (MalformedJwtException e) {
            return TokenValidationResult.invalid("Malformed token");
        } catch (Exception e) {
            return TokenValidationResult.invalid("Error validating token: " + e.getMessage());
        }
    }

    private String extractKeyIdFromToken(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                return null;
            }

            String headerJson = new String(Base64.getUrlDecoder().decode(parts[0]));
            if (headerJson.contains("\"kid\"")) {
                int kidStart = headerJson.indexOf("\"kid\"");
                int valueStart = headerJson.indexOf(":", kidStart) + 1;
                int valueEnd = headerJson.indexOf(",", valueStart);
                if (valueEnd == -1) {
                    valueEnd = headerJson.indexOf("}", valueStart);
                }
                String kidValue = headerJson.substring(valueStart, valueEnd).trim();
                return kidValue.startsWith("\"") && kidValue.endsWith("\"")
                        ? kidValue.substring(1, kidValue.length() - 1)
                        : kidValue;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private PublicKey getPublicKey(String keyId) {
        if (keyCache.containsKey(keyId)) {
            return keyCache.get(keyId);
        }

        try {
            String activeKeyId = keyIdStoreService.getActiveKeyId();
            String previousKeyId = keyIdStoreService.getPreviousKeyId();

            if (!keyId.equals(activeKeyId) && !keyId.equals(previousKeyId)) {
                return null;
            }

            PublicKey publicKey = keyStorageProvider.loadPublicKey(keyId);
            keyCache.put(keyId, publicKey);
            return publicKey;
        } catch (KeyStorageException e) {
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    public static class TokenValidationResult {
        private final boolean valid;
        private final boolean revoked;
        private final String message;
        private final Claims claims;

        private TokenValidationResult(boolean valid, boolean revoked, String message, Claims claims) {
            this.valid = valid;
            this.revoked = revoked;
            this.message = message;
            this.claims = claims;
        }

        public static TokenValidationResult valid(Claims claims) {
            return new TokenValidationResult(true, false, "Token is valid", claims);
        }

        public static TokenValidationResult invalid(String message) {
            return new TokenValidationResult(false, false, message, null);
        }

        public static TokenValidationResult revoked(String message) {
            return new TokenValidationResult(false, true, message, null);
        }

        public boolean isValid() {
            return valid;
        }

        public boolean isRevoked() {
            return revoked;
        }

        public String getMessage() {
            return message;
        }

        public Claims getClaims() {
            return claims;
        }
    }
}
