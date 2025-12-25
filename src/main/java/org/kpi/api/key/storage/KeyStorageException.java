package org.kpi.api.key.storage;

public class KeyStorageException extends Exception {
    public KeyStorageException(String message) {
        super(message);
    }

    public KeyStorageException(String message, Throwable cause) {
        super(message, cause);
    }
}