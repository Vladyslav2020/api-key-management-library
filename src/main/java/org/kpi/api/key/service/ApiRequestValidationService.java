package org.kpi.api.key.service;

import java.util.*;

public class ApiRequestValidationService {
    private final EndpointScopeRegistry endpointScopeRegistry;

    public ApiRequestValidationService(EndpointScopeRegistry endpointScopeRegistry) {
        this.endpointScopeRegistry = endpointScopeRegistry;
    }

    public ValidationResult validateRequest(String httpMethod, String requestPath, Set<String> apiKeyScopes) {
        try {
            Set<String> requiredScopes = endpointScopeRegistry.getRequiredScopes(httpMethod, requestPath);

            if (requiredScopes.isEmpty()) {
                return ValidationResult.success("No authorization required");
            }

            Set<String> missingScopes = new HashSet<>(requiredScopes);
            missingScopes.removeAll(apiKeyScopes);

            if (missingScopes.isEmpty()) {
                return ValidationResult.success("Authorization successful");
            } else {
                return ValidationResult.forbidden(
                        "Insufficient scopes. Missing: " + String.join(", ", missingScopes)
                );
            }
        } catch (Exception e) {
            return ValidationResult.error("Internal validation error: " + e.getMessage());
        }
    }

    public DetailedValidationResult validateRequestDetailed(String httpMethod, String requestPath,
                                                            Set<String> apiKeyScopes) {
        try {
            Set<String> requiredScopes = endpointScopeRegistry.getRequiredScopes(httpMethod, requestPath);
            Set<String> providedScopes = new HashSet<>(apiKeyScopes);
            Set<String> missingScopes = new HashSet<>(requiredScopes);
            missingScopes.removeAll(providedScopes);

            Set<String> extraScopes = new HashSet<>(providedScopes);
            extraScopes.removeAll(requiredScopes);

            boolean hasAccess = missingScopes.isEmpty();

            return new DetailedValidationResult(
                    hasAccess,
                    hasAccess ? "Authorization successful" : "Insufficient scopes",
                    requiredScopes,
                    providedScopes,
                    missingScopes,
                    extraScopes
            );
        } catch (Exception e) {
            return DetailedValidationResult.error("Validation error: " + e.getMessage());
        }
    }

    public static class ValidationResult {
        private final boolean authorized;
        private final String message;
        private final ValidationStatus status;

        private ValidationResult(boolean authorized, String message, ValidationStatus status) {
            this.authorized = authorized;
            this.message = message;
            this.status = status;
        }

        public static ValidationResult success(String message) {
            return new ValidationResult(true, message, ValidationStatus.SUCCESS);
        }

        public static ValidationResult forbidden(String message) {
            return new ValidationResult(false, message, ValidationStatus.FORBIDDEN);
        }

        public static ValidationResult error(String message) {
            return new ValidationResult(false, message, ValidationStatus.ERROR);
        }

        public boolean isAuthorized() { return authorized; }
        public String getMessage() { return message; }
        public ValidationStatus getStatus() { return status; }
    }

    public static class DetailedValidationResult extends ValidationResult {
        private final Set<String> requiredScopes;
        private final Set<String> providedScopes;
        private final Set<String> missingScopes;
        private final Set<String> extraScopes;

        public DetailedValidationResult(boolean authorized, String message,
                                        Set<String> requiredScopes, Set<String> providedScopes,
                                        Set<String> missingScopes, Set<String> extraScopes) {
            super(authorized, message, authorized ? ValidationStatus.SUCCESS : ValidationStatus.FORBIDDEN);
            this.requiredScopes = Collections.unmodifiableSet(requiredScopes);
            this.providedScopes = Collections.unmodifiableSet(providedScopes);
            this.missingScopes = Collections.unmodifiableSet(missingScopes);
            this.extraScopes = Collections.unmodifiableSet(extraScopes);
        }

        public static DetailedValidationResult error(String message) {
            return new DetailedValidationResult(false, message,
                    Collections.emptySet(), Collections.emptySet(),
                    Collections.emptySet(), Collections.emptySet());
        }

        public Set<String> getRequiredScopes() { return requiredScopes; }
        public Set<String> getProvidedScopes() { return providedScopes; }
        public Set<String> getMissingScopes() { return missingScopes; }
        public Set<String> getExtraScopes() { return extraScopes; }
    }

    public enum ValidationStatus {
        SUCCESS, FORBIDDEN, ERROR
    }
}
