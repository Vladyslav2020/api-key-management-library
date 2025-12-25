package org.kpi.api.key.service;

import org.kpi.api.key.storage.KeyStorageException;
import org.kpi.api.key.storage.KeyStorageProvider;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class KeyGenerationService {
    private final KeyStorageProvider keyStorageProvider;
    private final KeyIdStoreService keyIdStoreService;

    public KeyGenerationService(KeyStorageProvider keyStorageProvider, KeyIdStoreService keyIdStoreService) {
        this.keyStorageProvider = keyStorageProvider;
        this.keyIdStoreService = keyIdStoreService;
    }

    public String generateAndStoreNewKey() throws Exception {
        try {
            String kid = keyIdStoreService.generateNewKeyId();

            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair pair = keyGen.generateKeyPair();

            keyStorageProvider.storeKeyPair(kid, pair.getPrivate(), pair.getPublic());
            keyIdStoreService.registerNewKey(kid);

            return kid;
        } catch (NoSuchAlgorithmException | KeyStorageException e) {
            throw new Exception("Key generation failed", e);
        }
    }

    public String rotateKeys() throws Exception {
        String newKid = generateAndStoreNewKey();
        return newKid;
    }

    public boolean testStorage() {
        try {
            return keyStorageProvider.testConnection();
        } catch (KeyStorageException e) {
            return false;
        }
    }
}
