package org.kpi.api.key.service;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

public class EndpointScopeRegistry {
    private final Map<String, Set<String>> endpointScopes = new ConcurrentHashMap<>();
    private final Map<Pattern, Set<String>> patternScopes = new ConcurrentHashMap<>();
    private final Map<String, Boolean> endpointDpopRequirements = new ConcurrentHashMap<>();
    private final Map<Pattern, Boolean> patternDpopRequirements = new ConcurrentHashMap<>();

    public void registerEndpoint(String endpoint, Set<String> requiredScopes) {
        registerEndpoint(endpoint, requiredScopes, false);
    }

    public void registerEndpoint(String endpoint, Set<String> requiredScopes, boolean requireDpop) {
        if (endpoint.contains("*")) {
            String regex = endpoint.replace("*", "[^/]+");
            Pattern pattern = Pattern.compile(regex);
            patternScopes.put(pattern, requiredScopes);
            patternDpopRequirements.put(pattern, requireDpop);
        } else {
            endpointScopes.put(endpoint, requiredScopes);
            endpointDpopRequirements.put(endpoint, requireDpop);
        }
    }

    public Set<String> getRequiredScopes(String httpMethod, String path) {
        String endpoint = httpMethod + ":" + path;

        Set<String> scopes = endpointScopes.get(endpoint);
        if (scopes != null) {
            return scopes;
        }

        for (Map.Entry<Pattern, Set<String>> entry : patternScopes.entrySet()) {
            if (entry.getKey().matcher(endpoint).matches()) {
                return entry.getValue();
            }
        }

        return Set.of();
    }

    public boolean requiresDpop(String httpMethod, String path) {
        String endpoint = httpMethod + ":" + path;

        Boolean requiresDpop = endpointDpopRequirements.get(endpoint);
        if (requiresDpop != null) {
            return requiresDpop;
        }

        for (Map.Entry<Pattern, Boolean> entry : patternDpopRequirements.entrySet()) {
            if (entry.getKey().matcher(endpoint).matches()) {
                return entry.getValue();
            }
        }

        return false;
    }

    public boolean isEndpointRegistered(String httpMethod, String path) {
        String endpoint = httpMethod + ":" + path;

        if (endpointScopes.containsKey(endpoint)) {
            return true;
        }

        return patternScopes.keySet().stream()
                .anyMatch(pattern -> pattern.matcher(endpoint).matches());
    }

    public Map<String, Set<String>> getAllEndpoints() {
        return Map.copyOf(endpointScopes);
    }

    public void clearAll() {
        endpointScopes.clear();
        patternScopes.clear();
        endpointDpopRequirements.clear();
        patternDpopRequirements.clear();
    }
}

