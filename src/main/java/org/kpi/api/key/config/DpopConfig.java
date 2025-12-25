package org.kpi.api.key.config;

public class DpopConfig {
    private final long proofMaxAgeSeconds;
    private final String replayPrefix;

    public DpopConfig(long proofMaxAgeSeconds, String replayPrefix) {
        this.proofMaxAgeSeconds = proofMaxAgeSeconds;
        this.replayPrefix = replayPrefix;
    }

    public long getProofMaxAgeSeconds() { return proofMaxAgeSeconds; }
    public String getReplayPrefix() { return replayPrefix; }
}
