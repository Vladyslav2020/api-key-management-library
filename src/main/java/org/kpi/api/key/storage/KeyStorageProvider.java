package org.kpi.api.key.storage;

import java.security.PrivateKey;
import java.security.PublicKey;

public interface KeyStorageProvider {
    void storeKeyPair(String keyId, PrivateKey privateKey, PublicKey publicKey) throws KeyStorageException;
    PrivateKey loadPrivateKey(String keyId) throws KeyStorageException;
    PublicKey loadPublicKey(String keyId) throws KeyStorageException;
    boolean testConnection() throws KeyStorageException;
}
