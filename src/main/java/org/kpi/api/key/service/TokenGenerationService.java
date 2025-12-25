package org.kpi.api.key.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.kpi.api.key.config.TokenGenerationConfig;
import org.kpi.api.key.storage.KeyStorageException;
import org.kpi.api.key.storage.KeyStorageProvider;

import java.security.PrivateKey;
import java.time.Instant;
import java.util.*;

public class TokenGenerationService {
    private final TokenGenerationConfig config;
    private final KeyIdStoreService keyIdStoreService;
    private final KeyStorageProvider keyStorageProvider;
    private final RevocationService revocationService;

    public TokenGenerationService(TokenGenerationConfig config,
                                  KeyIdStoreService keyIdStoreService,
                                  KeyStorageProvider keyStorageProvider,
                                  RevocationService revocationService) {
        this.config = config;
        this.keyIdStoreService = keyIdStoreService;
        this.keyStorageProvider = keyStorageProvider;
        this.revocationService = revocationService;
    }

    public String generateToken(String subject, String audience, List<String> scopes, Map<String, Object> pop) {
        try {
            String keyId = keyIdStoreService.getActiveKeyId();
            if (keyId == null) {
                throw new RuntimeException("No active key available for token generation");
            }

            PrivateKey privateKey = keyStorageProvider.loadPrivateKey(keyId);
            Claims claims = createClaimsWithRevocationInfo(subject, audience, scopes, pop);

            return Jwts.builder()
                    .setClaims(claims)
                    .setHeaderParam("kid", keyId)
                    .signWith(SignatureAlgorithm.RS256, privateKey)
                    .compact();
        } catch (KeyStorageException e) {
            throw new RuntimeException("Failed to load private key", e);
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate token", e);
        }
    }

    private Claims createClaimsWithRevocationInfo(String subject, String audience, List<String> scopes, Map<String, Object> pop) {
        Instant now = Instant.now();
        long currentEpoch = revocationService.getCurrentRevocationEpoch();
        long currentRevIndex = revocationService.getCurrentRevocationIndex(currentEpoch);

        return Jwts.claims()
                .subject(subject)
                .audience().single(audience)
                .issuer(config.getIssuer())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(config.getDefaultExpirationSeconds())))
                .id(UUID.randomUUID().toString())
                .add("scopes", scopes)
                .add("pop", pop)
                .add("rev_epoch", currentEpoch)
                .add("rev_index", currentRevIndex)
                .build();
    }
}
