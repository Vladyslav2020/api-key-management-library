package org.kpi.api.key.storage;

public interface BloomFilterOperations {
    boolean addToFilter(String filterKey, String item);
    boolean existsInFilter(String filterKey, String item);
    void createFilter(String filterKey, double errorRate, long capacity);
    void deleteFilter(String filterKey);
    boolean filterExists(String filterKey);
}
