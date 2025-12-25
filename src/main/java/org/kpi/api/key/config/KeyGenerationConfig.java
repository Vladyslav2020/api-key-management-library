package org.kpi.api.key.config;

public class KeyGenerationConfig {
    private final String keysBasePath;
    private final String activeKeyIdKey;
    private final String previousKeyIdKey;
    private final boolean rotationEnabled;
    private final String rotationCron;

    public KeyGenerationConfig(String keysBasePath, String activeKeyIdKey, String previousKeyIdKey,
                               boolean rotationEnabled, String rotationCron) {
        this.keysBasePath = keysBasePath;
        this.activeKeyIdKey = activeKeyIdKey;
        this.previousKeyIdKey = previousKeyIdKey;
        this.rotationEnabled = rotationEnabled;
        this.rotationCron = rotationCron;
    }

    // getters
    public String getKeysBasePath() { return keysBasePath; }
    public String getActiveKeyIdKey() { return activeKeyIdKey; }
    public String getPreviousKeyIdKey() { return previousKeyIdKey; }
    public boolean isRotationEnabled() { return rotationEnabled; }
    public String getRotationCron() { return rotationCron; }
}

