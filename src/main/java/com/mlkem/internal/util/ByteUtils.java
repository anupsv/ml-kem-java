package com.mlkem.internal.util;

import java.util.Arrays;

/**
 * Utility functions for byte array operations.
 */
public final class ByteUtils {

    private ByteUtils() {
        // Utility class
    }

    /**
     * Concatenates multiple byte arrays into a single array.
     *
     * @param arrays the arrays to concatenate
     * @return the concatenated array
     */
    public static byte[] concat(byte[]... arrays) {
        int totalLength = 0;
        for (byte[] array : arrays) {
            totalLength += array.length;
        }

        byte[] result = new byte[totalLength];
        int offset = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, offset, array.length);
            offset += array.length;
        }
        return result;
    }

    /**
     * Extracts a slice from a byte array.
     *
     * @param array the source array
     * @param offset the starting offset
     * @param length the number of bytes to extract
     * @return the extracted slice
     */
    public static byte[] slice(byte[] array, int offset, int length) {
        return Arrays.copyOfRange(array, offset, offset + length);
    }

    /**
     * Converts an integer to a single byte (taking the low 8 bits).
     *
     * @param value the integer value
     * @return the low 8 bits as a byte
     */
    public static byte toByte(int value) {
        return (byte) (value & 0xFF);
    }

    /**
     * Converts a byte to an unsigned integer (0-255).
     *
     * @param b the byte
     * @return the unsigned integer value
     */
    public static int toUnsigned(byte b) {
        return b & 0xFF;
    }

    /**
     * Converts two bytes to a 16-bit unsigned integer (little-endian).
     *
     * @param bytes the byte array
     * @param offset the offset to read from
     * @return the 16-bit unsigned integer
     */
    public static int toUint16LE(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF) | ((bytes[offset + 1] & 0xFF) << 8);
    }

    /**
     * Writes a 16-bit integer to a byte array (little-endian).
     *
     * @param value the integer value
     * @param bytes the destination array
     * @param offset the offset to write to
     */
    public static void writeUint16LE(int value, byte[] bytes, int offset) {
        bytes[offset] = (byte) (value & 0xFF);
        bytes[offset + 1] = (byte) ((value >> 8) & 0xFF);
    }

    /**
     * Creates a new byte array filled with zeros.
     *
     * @param length the length of the array
     * @return a zero-filled byte array
     */
    public static byte[] zeros(int length) {
        return new byte[length];
    }

    /**
     * XORs two byte arrays of equal length.
     *
     * @param a first array
     * @param b second array
     * @return the XOR result
     * @throws IllegalArgumentException if arrays have different lengths
     */
    public static byte[] xor(byte[] a, byte[] b) {
        if (a.length != b.length) {
            throw new IllegalArgumentException("Arrays must have the same length");
        }
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }
}
