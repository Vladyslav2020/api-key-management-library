package org.kpi.api.key.service;

import io.jsonwebtoken.Claims;
import org.kpi.api.key.config.DpopConfig;
import org.kpi.api.key.storage.RedisStore;

import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class DpopValidationService {
    private final TokenVerificationService tokenVerificationService;
    private final RedisStore redisStore;
    private final DpopConfig config;

    public DpopValidationService(TokenVerificationService tokenVerificationService,
                                 RedisStore redisStore,
                                 DpopConfig config) {
        this.tokenVerificationService = tokenVerificationService;
        this.redisStore = redisStore;
        this.config = config;
    }

    public DpopValidationResult validateDpop(String dpopProof, String accessToken, String httpMethod, URI uri) {
        try {
            TokenVerificationService.TokenValidationResult tokenResult =
                    tokenVerificationService.validateToken(accessToken);
            if (!tokenResult.isValid()) {
                return DpopValidationResult.invalid("Invalid access token");
            }

            Claims tokenClaims = tokenResult.getClaims();
            PublicKey publicKey = extractPublicKeyFromToken(tokenClaims);
            if (publicKey == null) {
                return DpopValidationResult.invalid("No public key found in token");
            }

            String[] proofParts = dpopProof.split("\\.");
            if (proofParts.length != 2) {
                return DpopValidationResult.invalid("Invalid DPoP proof format");
            }

            String payloadBase64 = proofParts[0];
            String signatureBase64 = proofParts[1];

            byte[] payloadBytes = Base64.getUrlDecoder().decode(payloadBase64);
            String payload = new String(payloadBytes, StandardCharsets.UTF_8);

            String[] payloadParts = payload.split("\\|");
            if (payloadParts.length != 4) {
                return DpopValidationResult.invalid("Invalid payload format");
            }

            String proofMethod = payloadParts[0];
            String proofPath = payloadParts[1];
            String proofQuery = payloadParts[2];
            String timestampStr = payloadParts[3];

            if (!validateRequestDetails(proofMethod, proofPath, proofQuery, httpMethod, uri)) {
                return DpopValidationResult.invalid("Request details mismatch");
            }

            long timestamp = Long.parseLong(timestampStr);
            String proofHash = calculateProofHash(payload);

            if (!validateTimestampAndReplay(timestamp, proofHash)) {
                return DpopValidationResult.invalid("Invalid timestamp or replay detected");
            }

            byte[] signatureBytes = Base64.getUrlDecoder().decode(signatureBase64);
            if (!verifySignature(payloadBytes, signatureBytes, publicKey)) {
                return DpopValidationResult.invalid("Invalid signature");
            }

            recordProofUsage(proofHash);

            return DpopValidationResult.valid("DPoP validation successful");

        } catch (Exception e) {
            return DpopValidationResult.invalid("Error validating DPoP: " + e.getMessage());
        }
    }

    private PublicKey extractPublicKeyFromToken(Claims claims) {
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> popClaim = (Map<String, Object>) claims.get("pop");
            if (popClaim == null || !popClaim.containsKey("jwk")) {
                return null;
            }

            @SuppressWarnings("unchecked")
            Map<String, Object> jwk = (Map<String, Object>) popClaim.get("jwk");
            return extractPublicKeyFromJwkMap(jwk);

        } catch (Exception e) {
            return null;
        }
    }

    private PublicKey extractPublicKeyFromJwkMap(Map<String, Object> jwk) {
        try {
            if (!"RSA".equals(jwk.get("kty"))) {
                return null;
            }

            String nBase64Url = (String) jwk.get("n");
            String eBase64Url = (String) jwk.get("e");

            if (nBase64Url == null || eBase64Url == null) {
                return null;
            }

            Base64.Decoder urlDecoder = Base64.getUrlDecoder();
            BigInteger modulus = new BigInteger(1, urlDecoder.decode(nBase64Url));
            BigInteger exponent = new BigInteger(1, urlDecoder.decode(eBase64Url));

            RSAPublicKeySpec keySpec = new RSAPublicKeySpec(modulus, exponent);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePublic(keySpec);

        } catch (Exception e) {
            return null;
        }
    }

    private boolean validateRequestDetails(String proofMethod, String proofPath, String proofQuery,
                                           String httpMethod, URI uri) {
        if (!httpMethod.equalsIgnoreCase(proofMethod)) {
            return false;
        }

        if (!uri.getPath().equals(proofPath)) {
            return false;
        }

        String actualQuery = uri.getQuery();
        String expectedQuery = proofQuery.isEmpty() ? null : proofQuery;

        return !((actualQuery == null && expectedQuery != null) ||
                (actualQuery != null && !actualQuery.equals(expectedQuery)));
    }

    private boolean validateTimestampAndReplay(long timestamp, String proofHash) {
        long currentTime = Instant.now().getEpochSecond();

        if (timestamp < currentTime - config.getProofMaxAgeSeconds()) {
            return false;
        }

        String replayKey = config.getReplayPrefix() + "proof:" + proofHash;
        return !Boolean.TRUE.equals(redisStore.hasKey(replayKey));
    }

    private String calculateProofHash(String payload) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(payload.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    private boolean verifySignature(byte[] payload, byte[] signature, PublicKey publicKey) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(publicKey);
            sig.update(payload);
            return sig.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    private void recordProofUsage(String proofHash) {
        String replayKey = config.getReplayPrefix() + "proof:" + proofHash;
        redisStore.set(replayKey, "1", config.getProofMaxAgeSeconds() * 2, TimeUnit.SECONDS);
    }

    public static class DpopValidationResult {
        private final boolean valid;
        private final String message;

        private DpopValidationResult(boolean valid, String message) {
            this.valid = valid;
            this.message = message;
        }

        public static DpopValidationResult valid(String message) {
            return new DpopValidationResult(true, message);
        }

        public static DpopValidationResult invalid(String message) {
            return new DpopValidationResult(false, message);
        }

        public boolean isValid() { return valid; }
        public String getMessage() { return message; }
    }
}
