package org.kpi.api.key.service;

import io.jsonwebtoken.Claims;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public class ApiKeyService {
    private final TokenVerificationService tokenVerificationService;

    public ApiKeyService(TokenVerificationService tokenVerificationService) {
        this.tokenVerificationService = tokenVerificationService;
    }

    public Set<String> extractScopes(String apiKey) {
        TokenVerificationService.TokenValidationResult result =
                tokenVerificationService.validateToken(apiKey);

        if (!result.isValid()) {
            return Set.of();
        }

        return extractScopesFromClaims(result.getClaims());
    }

    @SuppressWarnings("unchecked")
    private Set<String> extractScopesFromClaims(Claims claims) {
        Object scopesObj = claims.get("scopes");
        if (scopesObj instanceof List) {
            return ((List<String>) scopesObj).stream().collect(Collectors.toSet());
        }
        return Set.of();
    }
}

