package com.mlkem.internal.pke;

/**
 * K-PKE key pair container.
 * Contains the encryption key (public) and decryption key (private) for K-PKE.
 */
public final class PKEKeyPair {

    private final byte[] encryptionKey;
    private final byte[] decryptionKey;

    /**
     * Creates a PKE key pair.
     *
     * @param encryptionKey the encryption (public) key bytes
     * @param decryptionKey the decryption (private) key bytes
     */
    public PKEKeyPair(byte[] encryptionKey, byte[] decryptionKey) {
        this.encryptionKey = encryptionKey.clone();
        this.decryptionKey = decryptionKey.clone();
    }

    /**
     * Returns the encryption (public) key.
     */
    public byte[] getEncryptionKey() {
        return encryptionKey.clone();
    }

    /**
     * Returns the decryption (private) key.
     */
    public byte[] getDecryptionKey() {
        return decryptionKey.clone();
    }
}
