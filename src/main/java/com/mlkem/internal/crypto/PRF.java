package com.mlkem.internal.crypto;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * Pseudorandom Function (PRF) based on SHAKE256.
 * Used for sampling secret polynomials via CBD.
 *
 * FIPS 203 defines PRF_eta(s, b) = SHAKE256(s || b)[0:64*eta]
 */
public final class PRF {

    private PRF() {
        // Utility class
    }

    /**
     * PRF function for CBD sampling.
     * PRF(key, nonce) = SHAKE256(key || nonce)[0:outputLength]
     *
     * @param key the 32-byte key (sigma or randomness)
     * @param nonce the nonce byte
     * @param outputLength the number of bytes to output
     * @return the PRF output
     */
    public static byte[] prf(byte[] key, int nonce, int outputLength) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(key, 0, key.length);
        shake.update((byte) nonce);
        byte[] output = new byte[outputLength];
        shake.doFinal(output, 0, outputLength);
        return output;
    }

    /**
     * PRF function with eta parameter.
     * Returns 64*eta bytes for CBD sampling.
     *
     * @param key the 32-byte key
     * @param nonce the nonce byte
     * @param eta the eta parameter (determines output length)
     * @return 64*eta bytes
     */
    public static byte[] prfEta(byte[] key, int nonce, int eta) {
        return prf(key, nonce, 64 * eta);
    }
}
