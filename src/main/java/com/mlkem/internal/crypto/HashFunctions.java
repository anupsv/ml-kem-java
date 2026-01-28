package com.mlkem.internal.crypto;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * Hash functions used in ML-KEM as defined in FIPS 203.
 *
 * H: SHA3-256 (produces 32-byte output)
 * G: SHA3-512 (produces 64-byte output, split into two 32-byte values)
 * J: SHAKE256 (produces 32-byte output)
 */
public final class HashFunctions {

    private HashFunctions() {
        // Utility class
    }

    /**
     * H function: SHA3-256 hash.
     * Used for hashing the encapsulation key.
     *
     * @param input the input bytes
     * @return 32-byte hash output
     */
    public static byte[] H(byte[] input) {
        SHA3Digest digest = new SHA3Digest(256);
        digest.update(input, 0, input.length);
        byte[] output = new byte[32];
        digest.doFinal(output, 0);
        return output;
    }

    /**
     * G function: SHA3-512 hash split into two 32-byte parts.
     * Used in key generation and encapsulation.
     *
     * @param input the input bytes
     * @return array of two 32-byte arrays [K, r]
     */
    public static byte[][] G(byte[] input) {
        SHA3Digest digest = new SHA3Digest(512);
        digest.update(input, 0, input.length);
        byte[] hash = new byte[64];
        digest.doFinal(hash, 0);

        byte[] k = new byte[32];
        byte[] r = new byte[32];
        System.arraycopy(hash, 0, k, 0, 32);
        System.arraycopy(hash, 32, r, 0, 32);

        return new byte[][] { k, r };
    }

    /**
     * J function: SHAKE256 producing 32 bytes.
     * Used for implicit rejection in decapsulation.
     *
     * @param input the input bytes
     * @return 32-byte output
     */
    public static byte[] J(byte[] input) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(input, 0, input.length);
        byte[] output = new byte[32];
        shake.doFinal(output, 0, 32);
        return output;
    }

    /**
     * J function with variable output length.
     *
     * @param input the input bytes
     * @param outputLength the desired output length
     * @return output bytes of specified length
     */
    public static byte[] J(byte[] input, int outputLength) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(input, 0, input.length);
        byte[] output = new byte[outputLength];
        shake.doFinal(output, 0, outputLength);
        return output;
    }
}
