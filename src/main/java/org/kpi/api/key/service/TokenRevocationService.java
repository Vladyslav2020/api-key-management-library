package org.kpi.api.key.service;

import java.util.Base64;

public class TokenRevocationService {
    private final RevocationService revocationService;
    private final EpochBloomFilterService epochBloomFilterService;

    public TokenRevocationService(RevocationService revocationService,
                                  EpochBloomFilterService epochBloomFilterService) {
        this.revocationService = revocationService;
        this.epochBloomFilterService = epochBloomFilterService;
    }

    public RevocationResult revokeToken(String token) {
        try {
            String jti = extractJti(token);
            if (jti == null) {
                return RevocationResult.failure("Invalid token: Could not extract JTI");
            }

            long currentEpoch = revocationService.getCurrentRevocationEpoch();

            if (isTokenRevoked(jti)) {
                return RevocationResult.failure("Token already revoked");
            }

            long newIndex = revocationService.incrementRevocationIndex(currentEpoch);
            epochBloomFilterService.addToEpochFilter(currentEpoch, jti);

            return RevocationResult.success("Token revoked successfully");
        } catch (Exception e) {
            return RevocationResult.failure("Error revoking token: " + e.getMessage());
        }
    }

    public boolean isTokenRevoked(String jti) {
        long currentEpoch = revocationService.getCurrentRevocationEpoch();

        if (epochBloomFilterService.existsInEpochFilter(currentEpoch, jti)) {
            return true;
        }

        long previousEpoch = currentEpoch - 1;
        if (previousEpoch > 0 && revocationService.isEpochActive(previousEpoch)) {
            return epochBloomFilterService.existsInEpochFilter(previousEpoch, jti);
        }

        return false;
    }

    public boolean isTokenRevokedOptimized(String jti, long tokenEpoch, long tokenRevIndex) {
        if (!revocationService.isEpochActive(tokenEpoch)) {
            return false;
        }

        long currentRevIndex = revocationService.getCurrentRevocationIndex(tokenEpoch);

        if (tokenRevIndex >= currentRevIndex) {
            return false;
        }

        return epochBloomFilterService.existsInEpochFilter(tokenEpoch, jti);
    }

    private String extractJti(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                return null;
            }

            String payload = parts[1];
            String decodedPayload = new String(Base64.getUrlDecoder().decode(payload));

            if (decodedPayload.contains("\"jti\"")) {
                int jtiStart = decodedPayload.indexOf("\"jti\"");
                int valueStart = decodedPayload.indexOf(":", jtiStart) + 1;
                int valueEnd = decodedPayload.indexOf(",", valueStart);
                if (valueEnd == -1) {
                    valueEnd = decodedPayload.indexOf("}", valueStart);
                }
                String jtiValue = decodedPayload.substring(valueStart, valueEnd).trim();
                return jtiValue.startsWith("\"") && jtiValue.endsWith("\"")
                        ? jtiValue.substring(1, jtiValue.length() - 1)
                        : jtiValue;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    public static class RevocationResult {
        private final boolean success;
        private final String message;

        private RevocationResult(boolean success, String message) {
            this.success = success;
            this.message = message;
        }

        public static RevocationResult success(String message) {
            return new RevocationResult(true, message);
        }

        public static RevocationResult failure(String message) {
            return new RevocationResult(false, message);
        }

        public boolean isSuccess() { return success; }
        public String getMessage() { return message; }
    }
}

