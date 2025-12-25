package org.kpi.api.key.service;

import org.kpi.api.key.config.KeyGenerationConfig;
import org.kpi.api.key.storage.RedisStore;

import java.util.UUID;

public class KeyIdStoreService {
    private final RedisStore redisStore;
    private final KeyGenerationConfig config;

    public KeyIdStoreService(RedisStore redisStore, KeyGenerationConfig config) {
        this.redisStore = redisStore;
        this.config = config;
    }

    public String getActiveKeyId() {
        return redisStore.get(config.getActiveKeyIdKey());
    }

    public String getPreviousKeyId() {
        return redisStore.get(config.getPreviousKeyIdKey());
    }

    public void registerNewKey(String newKeyId) {
        String currentActive = getActiveKeyId();
        if (currentActive != null) {
            redisStore.set(config.getPreviousKeyIdKey(), currentActive, 0, null);
        }
        redisStore.set(config.getActiveKeyIdKey(), newKeyId, 0, null);
    }

    public String generateNewKeyId() {
        return "rsa-" + UUID.randomUUID();
    }
}
