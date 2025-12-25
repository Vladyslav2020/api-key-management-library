package org.kpi.api.key.storage;

import java.util.concurrent.TimeUnit;

public interface RedisStore {
    void set(String key, String value, long timeout, TimeUnit unit);
    Boolean hasKey(String key);
    String get(String key);
    Boolean delete(String key);

    Long increment(String key);
    Long incrementAndExpire(String key, long timeout, TimeUnit unit);
    void setIfAbsent(String key, String value, long timeout, TimeUnit unit);
}
