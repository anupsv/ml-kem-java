package com.mlkem;

/**
 * Result of ML-KEM encapsulation operation.
 * Contains the shared secret and ciphertext.
 */
public interface Encapsulation {

    /**
     * Returns the shared secret (32 bytes).
     *
     * @return the shared secret
     */
    byte[] getSharedSecret();

    /**
     * Returns the ciphertext.
     *
     * @return the ciphertext
     */
    byte[] getCiphertext();
}
