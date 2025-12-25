package org.kpi.api.key.config;

public class RevocationConfig {
    private final String epochKey;
    private final String indexPrefix;
    private final String epochStartPrefix;
    private final long epochDurationSeconds;
    private final long epochCheckInterval;
    private final String bloomFilterPrefix;
    private final String revokedJtiPrefix;
    private final double bloomFilterErrorRate;
    private final long bloomFilterCapacity;

    public RevocationConfig(String epochKey, String indexPrefix, String epochStartPrefix,
                            long epochDurationSeconds, long epochCheckInterval,
                            String bloomFilterPrefix, String revokedJtiPrefix,
                            double bloomFilterErrorRate, long bloomFilterCapacity) {
        this.epochKey = epochKey;
        this.indexPrefix = indexPrefix;
        this.epochStartPrefix = epochStartPrefix;
        this.epochDurationSeconds = epochDurationSeconds;
        this.epochCheckInterval = epochCheckInterval;
        this.bloomFilterPrefix = bloomFilterPrefix;
        this.revokedJtiPrefix = revokedJtiPrefix;
        this.bloomFilterErrorRate = bloomFilterErrorRate;
        this.bloomFilterCapacity = bloomFilterCapacity;
    }

    public String getEpochKey() { return epochKey; }
    public String getIndexPrefix() { return indexPrefix; }
    public String getEpochStartPrefix() { return epochStartPrefix; }
    public long getEpochDurationSeconds() { return epochDurationSeconds; }
    public long getEpochCheckInterval() { return epochCheckInterval; }
    public String getBloomFilterPrefix() { return bloomFilterPrefix; }
    public String getRevokedJtiPrefix() { return revokedJtiPrefix; }
    public double getBloomFilterErrorRate() { return bloomFilterErrorRate; }
    public long getBloomFilterCapacity() { return bloomFilterCapacity; }
}
