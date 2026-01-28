package com.mlkem.internal.encode;

import com.mlkem.internal.algebra.FieldElement;
import com.mlkem.internal.algebra.Polynomial;

/**
 * Byte encoding and decoding functions for ML-KEM.
 * Implements ByteEncode and ByteDecode from FIPS 203.
 */
public final class ByteEncoding {

    private static final int N = 256;
    private static final int Q = FieldElement.Q;

    private ByteEncoding() {
        // Utility class
    }

    /**
     * Encodes polynomial coefficients to bytes (ByteEncode_d in FIPS 203).
     * Each coefficient is d bits; 256 coefficients produce 256*d/8 bytes.
     *
     * @param coefficients the polynomial coefficients
     * @param d bits per coefficient
     * @return encoded bytes
     */
    public static byte[] encodePolynomial(int[] coefficients, int d) {
        int byteLen = (N * d) / 8;
        byte[] bytes = new byte[byteLen];

        if (d == 1) {
            // Each byte holds 8 coefficients
            for (int i = 0; i < N / 8; i++) {
                int b = 0;
                for (int j = 0; j < 8; j++) {
                    b |= (coefficients[8 * i + j] & 1) << j;
                }
                bytes[i] = (byte) b;
            }
        } else if (d == 4) {
            // Each byte holds 2 coefficients
            for (int i = 0; i < N / 2; i++) {
                int low = coefficients[2 * i] & 0x0F;
                int high = coefficients[2 * i + 1] & 0x0F;
                bytes[i] = (byte) (low | (high << 4));
            }
        } else if (d == 5) {
            // 5 bits per coefficient, 8 coefficients = 40 bits = 5 bytes
            for (int i = 0; i < N / 8; i++) {
                long bits = 0;
                for (int j = 0; j < 8; j++) {
                    bits |= ((long) (coefficients[8 * i + j] & 0x1F)) << (5 * j);
                }
                for (int j = 0; j < 5; j++) {
                    bytes[5 * i + j] = (byte) (bits >> (8 * j));
                }
            }
        } else if (d == 10) {
            // 10 bits per coefficient, 4 coefficients = 40 bits = 5 bytes
            for (int i = 0; i < N / 4; i++) {
                long bits = 0;
                for (int j = 0; j < 4; j++) {
                    bits |= ((long) (coefficients[4 * i + j] & 0x3FF)) << (10 * j);
                }
                for (int j = 0; j < 5; j++) {
                    bytes[5 * i + j] = (byte) (bits >> (8 * j));
                }
            }
        } else if (d == 11) {
            // 11 bits per coefficient, 8 coefficients = 88 bits = 11 bytes
            for (int i = 0; i < N / 8; i++) {
                int c0 = coefficients[8 * i] & 0x7FF;
                int c1 = coefficients[8 * i + 1] & 0x7FF;
                int c2 = coefficients[8 * i + 2] & 0x7FF;
                int c3 = coefficients[8 * i + 3] & 0x7FF;
                int c4 = coefficients[8 * i + 4] & 0x7FF;
                int c5 = coefficients[8 * i + 5] & 0x7FF;
                int c6 = coefficients[8 * i + 6] & 0x7FF;
                int c7 = coefficients[8 * i + 7] & 0x7FF;

                bytes[11 * i + 0] = (byte) c0;
                bytes[11 * i + 1] = (byte) ((c0 >> 8) | (c1 << 3));
                bytes[11 * i + 2] = (byte) ((c1 >> 5) | (c2 << 6));
                bytes[11 * i + 3] = (byte) (c2 >> 2);
                bytes[11 * i + 4] = (byte) ((c2 >> 10) | (c3 << 1));
                bytes[11 * i + 5] = (byte) ((c3 >> 7) | (c4 << 4));
                bytes[11 * i + 6] = (byte) ((c4 >> 4) | (c5 << 7));
                bytes[11 * i + 7] = (byte) (c5 >> 1);
                bytes[11 * i + 8] = (byte) ((c5 >> 9) | (c6 << 2));
                bytes[11 * i + 9] = (byte) ((c6 >> 6) | (c7 << 5));
                bytes[11 * i + 10] = (byte) (c7 >> 3);
            }
        } else if (d == 12) {
            // 12 bits per coefficient, 2 coefficients = 24 bits = 3 bytes
            for (int i = 0; i < N / 2; i++) {
                int a = coefficients[2 * i] & 0xFFF;
                int b = coefficients[2 * i + 1] & 0xFFF;
                bytes[3 * i] = (byte) a;
                bytes[3 * i + 1] = (byte) ((a >> 8) | (b << 4));
                bytes[3 * i + 2] = (byte) (b >> 4);
            }
        } else {
            throw new IllegalArgumentException("Unsupported d: " + d);
        }

        return bytes;
    }

    /**
     * Decodes bytes to polynomial coefficients (ByteDecode_d in FIPS 203).
     *
     * @param bytes the encoded bytes
     * @param d bits per coefficient
     * @return decoded coefficients
     */
    public static int[] decodePolynomial(byte[] bytes, int d) {
        int[] coefficients = new int[N];

        if (d == 1) {
            for (int i = 0; i < N / 8; i++) {
                int b = bytes[i] & 0xFF;
                for (int j = 0; j < 8; j++) {
                    coefficients[8 * i + j] = (b >> j) & 1;
                }
            }
        } else if (d == 4) {
            for (int i = 0; i < N / 2; i++) {
                int b = bytes[i] & 0xFF;
                coefficients[2 * i] = b & 0x0F;
                coefficients[2 * i + 1] = (b >> 4) & 0x0F;
            }
        } else if (d == 5) {
            for (int i = 0; i < N / 8; i++) {
                long bits = 0;
                for (int j = 0; j < 5; j++) {
                    bits |= ((long) (bytes[5 * i + j] & 0xFF)) << (8 * j);
                }
                for (int j = 0; j < 8; j++) {
                    coefficients[8 * i + j] = (int) ((bits >> (5 * j)) & 0x1F);
                }
            }
        } else if (d == 10) {
            for (int i = 0; i < N / 4; i++) {
                long bits = 0;
                for (int j = 0; j < 5; j++) {
                    bits |= ((long) (bytes[5 * i + j] & 0xFF)) << (8 * j);
                }
                for (int j = 0; j < 4; j++) {
                    coefficients[4 * i + j] = (int) ((bits >> (10 * j)) & 0x3FF);
                }
            }
        } else if (d == 11) {
            // 11 bits per coefficient, 8 coefficients = 88 bits = 11 bytes
            for (int i = 0; i < N / 8; i++) {
                int b0 = bytes[11 * i + 0] & 0xFF;
                int b1 = bytes[11 * i + 1] & 0xFF;
                int b2 = bytes[11 * i + 2] & 0xFF;
                int b3 = bytes[11 * i + 3] & 0xFF;
                int b4 = bytes[11 * i + 4] & 0xFF;
                int b5 = bytes[11 * i + 5] & 0xFF;
                int b6 = bytes[11 * i + 6] & 0xFF;
                int b7 = bytes[11 * i + 7] & 0xFF;
                int b8 = bytes[11 * i + 8] & 0xFF;
                int b9 = bytes[11 * i + 9] & 0xFF;
                int b10 = bytes[11 * i + 10] & 0xFF;

                coefficients[8 * i + 0] = (b0 | (b1 << 8)) & 0x7FF;
                coefficients[8 * i + 1] = ((b1 >> 3) | (b2 << 5)) & 0x7FF;
                coefficients[8 * i + 2] = ((b2 >> 6) | (b3 << 2) | (b4 << 10)) & 0x7FF;
                coefficients[8 * i + 3] = ((b4 >> 1) | (b5 << 7)) & 0x7FF;
                coefficients[8 * i + 4] = ((b5 >> 4) | (b6 << 4)) & 0x7FF;
                coefficients[8 * i + 5] = ((b6 >> 7) | (b7 << 1) | (b8 << 9)) & 0x7FF;
                coefficients[8 * i + 6] = ((b8 >> 2) | (b9 << 6)) & 0x7FF;
                coefficients[8 * i + 7] = ((b9 >> 5) | (b10 << 3)) & 0x7FF;
            }
        } else if (d == 12) {
            for (int i = 0; i < N / 2; i++) {
                int b0 = bytes[3 * i] & 0xFF;
                int b1 = bytes[3 * i + 1] & 0xFF;
                int b2 = bytes[3 * i + 2] & 0xFF;
                coefficients[2 * i] = b0 | ((b1 & 0x0F) << 8);
                coefficients[2 * i + 1] = (b1 >> 4) | (b2 << 4);

                // For d=12 decoding, apply constant-time modular reduction
                coefficients[2 * i] = FieldElement.reduce(coefficients[2 * i]);
                coefficients[2 * i + 1] = FieldElement.reduce(coefficients[2 * i + 1]);
            }
        } else {
            throw new IllegalArgumentException("Unsupported d: " + d);
        }

        return coefficients;
    }

    /**
     * Encodes a vector of polynomials.
     *
     * @param polys the polynomials
     * @param d bits per coefficient
     * @return encoded bytes
     */
    public static byte[] encodeVector(Polynomial[] polys, int d) {
        int polyByteLen = (N * d) / 8;
        byte[] result = new byte[polys.length * polyByteLen];

        for (int i = 0; i < polys.length; i++) {
            byte[] encoded = encodePolynomial(polys[i].getCoefficients(), d);
            System.arraycopy(encoded, 0, result, i * polyByteLen, polyByteLen);
        }

        return result;
    }

    /**
     * Decodes bytes to a vector of polynomials.
     *
     * @param bytes the encoded bytes
     * @param k number of polynomials
     * @param d bits per coefficient
     * @return decoded polynomials
     */
    public static Polynomial[] decodeVector(byte[] bytes, int k, int d) {
        int polyByteLen = (N * d) / 8;
        Polynomial[] polys = new Polynomial[k];

        for (int i = 0; i < k; i++) {
            byte[] polyBytes = new byte[polyByteLen];
            System.arraycopy(bytes, i * polyByteLen, polyBytes, 0, polyByteLen);
            polys[i] = new Polynomial(decodePolynomial(polyBytes, d));
        }

        return polys;
    }
}
