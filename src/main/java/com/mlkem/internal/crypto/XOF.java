package com.mlkem.internal.crypto;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * Extendable Output Function (XOF) based on SHAKE128.
 * Used for sampling uniform polynomials (matrix A expansion).
 *
 * FIPS 203 uses XOF(rho, i, j) = SHAKE128(rho || i || j)
 */
public final class XOF {

    private final SHAKEDigest shake;

    /**
     * Creates an XOF instance initialized with seed and indices.
     *
     * @param seed the 32-byte seed (rho)
     * @param i first index byte
     * @param j second index byte
     */
    private XOF(byte[] seed, byte i, byte j) {
        this.shake = new SHAKEDigest(128);
        shake.update(seed, 0, seed.length);
        shake.update(i);
        shake.update(j);
    }

    /**
     * Creates a new XOF instance for uniform polynomial sampling.
     *
     * @param seed the 32-byte seed (rho)
     * @param i first index (row)
     * @param j second index (column)
     * @return new XOF instance
     */
    public static XOF create(byte[] seed, int i, int j) {
        return new XOF(seed, (byte) i, (byte) j);
    }

    /**
     * Squeezes the specified number of bytes from the XOF.
     *
     * @param length the number of bytes to squeeze
     * @return the squeezed bytes
     */
    public byte[] squeeze(int length) {
        byte[] output = new byte[length];
        shake.doOutput(output, 0, length);
        return output;
    }

    /**
     * Squeezes bytes into the provided array.
     *
     * @param output the destination array
     * @param offset the offset in the destination array
     * @param length the number of bytes to squeeze
     */
    public void squeeze(byte[] output, int offset, int length) {
        shake.doOutput(output, offset, length);
    }

    /**
     * Squeezes 3 bytes and returns them as an array.
     * Used for rejection sampling in uniform polynomial generation.
     *
     * @return 3 bytes from the XOF
     */
    public byte[] squeeze3() {
        byte[] output = new byte[3];
        shake.doOutput(output, 0, 3);
        return output;
    }
}
