package com.mlkem.internal.util;

/**
 * Constant-time utility operations for security-critical comparisons.
 * These operations avoid timing side-channels by ensuring execution time
 * is independent of the data being processed.
 */
public final class ConstantTime {

    private ConstantTime() {
        // Utility class
    }

    /**
     * Compares two byte arrays in constant time.
     * The comparison time is independent of where the first difference occurs.
     * Note: Length comparison is not constant-time; use equalsFixedLength()
     * when lengths are known to be equal.
     *
     * @param a first array
     * @param b second array
     * @return true if arrays are equal, false otherwise
     */
    public static boolean equals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }

        int result = 0;
        for (int i = 0; i < a.length; i++) {
            result |= a[i] ^ b[i];
        }
        return result == 0;
    }

    /**
     * Compares two byte arrays of known equal length in constant time.
     * This method is fully constant-time as it assumes both arrays have
     * the expected length (no early return on length mismatch).
     * IMPORTANT: Caller MUST ensure both arrays have at least 'length' bytes.
     *
     * @param a first array
     * @param b second array
     * @param length number of bytes to compare
     * @return true if the first 'length' bytes are equal, false otherwise
     */
    public static boolean equalsFixedLength(byte[] a, byte[] b, int length) {
        int result = 0;
        for (int i = 0; i < length; i++) {
            result |= a[i] ^ b[i];
        }
        return result == 0;
    }

    /**
     * Conditionally selects between two byte arrays in constant time.
     * Returns a copy of 'ifTrue' if condition is true, otherwise a copy of 'ifFalse'.
     *
     * @param condition the selection condition
     * @param ifTrue the value to return if condition is true
     * @param ifFalse the value to return if condition is false
     * @return selected array (always a new copy)
     * @throws IllegalArgumentException if arrays have different lengths
     */
    public static byte[] select(boolean condition, byte[] ifTrue, byte[] ifFalse) {
        if (ifTrue.length != ifFalse.length) {
            throw new IllegalArgumentException("Arrays must have the same length");
        }

        // Convert condition to all-ones or all-zeros mask
        int mask = condition ? 0xFF : 0x00;
        int notMask = ~mask;

        byte[] result = new byte[ifTrue.length];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) ((ifTrue[i] & mask) | (ifFalse[i] & notMask));
        }
        return result;
    }

    /**
     * Conditionally copies bytes in constant time.
     * If condition is true, copies src to dest; otherwise leaves dest unchanged.
     * Always reads from both arrays to ensure constant-time behavior.
     *
     * @param condition the copy condition
     * @param dest the destination array
     * @param src the source array
     * @throws IllegalArgumentException if arrays have different lengths
     */
    public static void conditionalCopy(boolean condition, byte[] dest, byte[] src) {
        if (dest.length != src.length) {
            throw new IllegalArgumentException("Arrays must have the same length");
        }

        int mask = condition ? 0xFF : 0x00;
        int notMask = ~mask;

        for (int i = 0; i < dest.length; i++) {
            dest[i] = (byte) ((src[i] & mask) | (dest[i] & notMask));
        }
    }

    /**
     * Conditionally selects between two integers in constant time.
     *
     * @param condition the selection condition
     * @param ifTrue the value to return if condition is true
     * @param ifFalse the value to return if condition is false
     * @return selected integer
     */
    public static int select(boolean condition, int ifTrue, int ifFalse) {
        int mask = condition ? -1 : 0;
        return (ifTrue & mask) | (ifFalse & ~mask);
    }

    /**
     * Zeroizes a byte array containing sensitive data.
     * This method attempts to prevent compiler optimization from removing
     * the zeroization by using a volatile-like access pattern.
     *
     * Note: In Java, guaranteeing zeroization is challenging due to JIT
     * optimizations. This implementation uses best-effort techniques.
     *
     * @param data the array to zeroize (may be null)
     */
    public static void zeroize(byte[] data) {
        if (data == null) {
            return;
        }
        // Fill with zeros
        java.util.Arrays.fill(data, (byte) 0);
        // Memory barrier to help prevent optimization
        // Reading the array after writing makes it harder for
        // the compiler to optimize away the fill
        if (data.length > 0) {
            // Volatile read of array element to create memory barrier
            @SuppressWarnings("unused")
            byte dummy = data[0];
        }
    }

    /**
     * Zeroizes an int array containing sensitive data.
     *
     * @param data the array to zeroize (may be null)
     */
    public static void zeroize(int[] data) {
        if (data == null) {
            return;
        }
        java.util.Arrays.fill(data, 0);
        if (data.length > 0) {
            @SuppressWarnings("unused")
            int dummy = data[0];
        }
    }
}
