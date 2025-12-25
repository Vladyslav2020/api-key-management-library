package org.kpi.api.key.service;

import org.kpi.api.key.config.RevocationConfig;
import org.kpi.api.key.storage.RedisStore;

import java.time.Instant;
import java.util.concurrent.TimeUnit;

public class RevocationService {
    private final RedisStore redisStore;
    private final EpochBloomFilterService epochBloomFilterService;
    private final RevocationConfig config;

    public RevocationService(RedisStore redisStore, EpochBloomFilterService epochBloomFilterService,
                           RevocationConfig config) {
        this.redisStore = redisStore;
        this.epochBloomFilterService = epochBloomFilterService;
        this.config = config;
    }

    public long getCurrentRevocationEpoch() {
        String revEpochStr = redisStore.get(config.getEpochKey());
        return (revEpochStr != null) ? Long.parseLong(revEpochStr) : 1;
    }

    public long getCurrentRevocationIndex(long epoch) {
        String indexKey = config.getIndexPrefix() + epoch;
        String indexStr = redisStore.get(indexKey);
        return (indexStr != null) ? Long.parseLong(indexStr) : 0;
    }

    public long incrementRevocationIndex(long epoch) {
        String indexKey = config.getIndexPrefix() + epoch;
        return redisStore.incrementAndExpire(indexKey,
                                           (config.getEpochDurationSeconds() * 2) + 300,
                                           TimeUnit.SECONDS);
    }

    public void initializeEpochIfNeeded() {
        String currentEpochStr = redisStore.get(config.getEpochKey());
        if (currentEpochStr == null) {
            redisStore.setIfAbsent(config.getEpochKey(), "1", 0, null);
            String epochStartKey = config.getEpochStartPrefix() + "1";
            redisStore.setIfAbsent(epochStartKey, String.valueOf(Instant.now().getEpochSecond()),
                                 (config.getEpochDurationSeconds() * 2) + 300, TimeUnit.SECONDS);
        }
    }

    public EpochRotationResult manualRotateEpoch() {
        try {
            long currentEpoch = getCurrentRevocationEpoch();
            long currentTime = Instant.now().getEpochSecond();

            String epochStartKey = config.getEpochStartPrefix() + currentEpoch;
            String startTimeStr = redisStore.get(epochStartKey);
            long epochStartTime = (startTimeStr != null) ? Long.parseLong(startTimeStr) : currentTime;

            long epochAge = currentTime - epochStartTime;

            EpochRotationResult result = rotateEpoch(currentEpoch);
            result.setEpochAge(epochAge);
            result.setManualRotation(true);

            return result;
        } catch (Exception e) {
            return EpochRotationResult.failure("Manual rotation failed: " + e.getMessage());
        }
    }

    public boolean shouldRotateEpoch() {
        long currentEpoch = getCurrentRevocationEpoch();
        String epochStartKey = config.getEpochStartPrefix() + currentEpoch;
        String startTimeStr = redisStore.get(epochStartKey);

        if (startTimeStr == null) {
            redisStore.set(epochStartKey, String.valueOf(Instant.now().getEpochSecond()),
                    (config.getEpochDurationSeconds() * 2) + 300, TimeUnit.SECONDS);
            return false;
        }

        long epochStartTime = Long.parseLong(startTimeStr);
        long currentTime = Instant.now().getEpochSecond();

        return currentTime - epochStartTime >= config.getEpochDurationSeconds();
    }

    private EpochRotationResult rotateEpoch(long currentEpoch) {
        long newEpoch = currentEpoch + 1;
        long currentTime = Instant.now().getEpochSecond();

        redisStore.set(config.getEpochKey(), String.valueOf(newEpoch), 0, null);

        String newEpochStartKey = config.getEpochStartPrefix() + newEpoch;
        redisStore.set(newEpochStartKey, String.valueOf(currentTime),
                (config.getEpochDurationSeconds() * 2) + 300, TimeUnit.SECONDS);

        String newIndexKey = config.getIndexPrefix() + newEpoch;
        redisStore.set(newIndexKey, "0",
                (config.getEpochDurationSeconds() * 2) + 300, TimeUnit.SECONDS);

        CleanupResult cleanupResult = cleanupOldEpochs(newEpoch);

        return EpochRotationResult.success(currentEpoch, newEpoch,
                cleanupResult.getClearedEpoch(),
                cleanupResult.getItemsCleared());
    }

    private CleanupResult cleanupOldEpochs(long currentEpoch) {
        long epochToClean = currentEpoch - 2;

        if (epochToClean <= 0) {
            return new CleanupResult(-1, 0);
        }

        int itemsCleared = 0;

        try {
            String oldEpochStartKey = config.getEpochStartPrefix() + epochToClean;
            if (redisStore.get(oldEpochStartKey) != null) {
                redisStore.delete(oldEpochStartKey);
                itemsCleared++;
            }

            String oldIndexKey = config.getIndexPrefix() + epochToClean;
            if (redisStore.get(oldIndexKey) != null) {
                redisStore.delete(oldIndexKey);
                itemsCleared++;
            }

            epochBloomFilterService.cleanupEpochData(epochToClean);
            itemsCleared += 2;
        } catch (Exception e) {
        }

        return new CleanupResult(epochToClean, itemsCleared);
    }

    public boolean isEpochActive(long epoch) {
        long currentEpoch = getCurrentRevocationEpoch();
        return epoch >= (currentEpoch - 1) && epoch <= currentEpoch;
    }

    public static class EpochRotationResult {
        private final boolean success;
        private final String message;
        private final long oldEpoch;
        private final long newEpoch;
        private final long clearedEpoch;
        private final int itemsCleared;
        private long epochAge;
        private boolean manualRotation;

        private EpochRotationResult(boolean success, String message, long oldEpoch, long newEpoch, long clearedEpoch, int itemsCleared) {
            this.success = success;
            this.message = message;
            this.oldEpoch = oldEpoch;
            this.newEpoch = newEpoch;
            this.clearedEpoch = clearedEpoch;
            this.itemsCleared = itemsCleared;
        }

        public static EpochRotationResult success(long oldEpoch, long newEpoch, long clearedEpoch, int itemsCleared) {
            return new EpochRotationResult(true, "Epoch rotation successful", oldEpoch, newEpoch, clearedEpoch, itemsCleared);
        }

        public static EpochRotationResult failure(String message) {
            return new EpochRotationResult(false, message, -1, -1, -1, 0);
        }

        public boolean isSuccess() { return success; }
        public String getMessage() { return message; }
        public long getOldEpoch() { return oldEpoch; }
        public long getNewEpoch() { return newEpoch; }
        public long getClearedEpoch() { return clearedEpoch; }
        public int getItemsCleared() { return itemsCleared; }
        public long getEpochAge() { return epochAge; }
        public void setEpochAge(long epochAge) { this.epochAge = epochAge; }
        public boolean isManualRotation() { return manualRotation; }
        public void setManualRotation(boolean manualRotation) { this.manualRotation = manualRotation; }
    }

    public static class CleanupResult {
        private final long clearedEpoch;
        private final int itemsCleared;

        public CleanupResult(long clearedEpoch, int itemsCleared) {
            this.clearedEpoch = clearedEpoch;
            this.itemsCleared = itemsCleared;
        }

        public long getClearedEpoch() { return clearedEpoch; }
        public int getItemsCleared() { return itemsCleared; }
    }
}
