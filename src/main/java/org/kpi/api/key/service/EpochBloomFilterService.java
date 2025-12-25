package org.kpi.api.key.service;

import org.kpi.api.key.config.RevocationConfig;
import org.kpi.api.key.storage.BloomFilterOperations;
import org.kpi.api.key.storage.RedisStore;

import java.util.concurrent.TimeUnit;

public class EpochBloomFilterService {
    private final BloomFilterOperations bloomFilterOps;
    private final RedisStore redisStore;
    private final RevocationConfig config;

    public EpochBloomFilterService(BloomFilterOperations bloomFilterOps,
                                   RedisStore redisStore,
                                   RevocationConfig config) {
        this.bloomFilterOps = bloomFilterOps;
        this.redisStore = redisStore;
        this.config = config;
    }

    public boolean addToEpochFilter(long epoch, String jti) {
        String bloomFilterKey = config.getBloomFilterPrefix() + epoch;
        String jtiSetKey = config.getRevokedJtiPrefix() + epoch;

        ensureBloomFilterExists(bloomFilterKey);

        boolean bloomResult = bloomFilterOps.addToFilter(bloomFilterKey, jti);

        String jtiKey = jtiSetKey + ":" + jti;
        redisStore.set(jtiKey, "1",
                (config.getEpochDurationSeconds() * 2) + 300,
                TimeUnit.SECONDS);

        return bloomResult;
    }

    public boolean existsInEpochFilter(long epoch, String jti) {
        String bloomFilterKey = config.getBloomFilterPrefix() + epoch;

        if (!bloomFilterOps.filterExists(bloomFilterKey)) {
            return false;
        }

        if (!bloomFilterOps.existsInFilter(bloomFilterKey, jti)) {
            return false;
        }

        String jtiSetKey = config.getRevokedJtiPrefix() + epoch;
        String jtiKey = jtiSetKey + ":" + jti;
        return redisStore.get(jtiKey) != null;
    }

    public void cleanupEpochData(long epoch) {
        String bloomFilterKey = config.getBloomFilterPrefix() + epoch;
        bloomFilterOps.deleteFilter(bloomFilterKey);

        String jtiSetKey = config.getRevokedJtiPrefix() + epoch;
    }

    private void ensureBloomFilterExists(String bloomFilterKey) {
        if (!bloomFilterOps.filterExists(bloomFilterKey)) {
            bloomFilterOps.createFilter(bloomFilterKey,
                    config.getBloomFilterErrorRate(),
                    config.getBloomFilterCapacity());
        }
    }
}

