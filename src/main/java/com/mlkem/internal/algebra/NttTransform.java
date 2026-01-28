package com.mlkem.internal.algebra;

import static com.mlkem.internal.algebra.FieldElement.*;

/**
 * Number-Theoretic Transform (NTT) implementation for ML-KEM.
 * Implements Algorithms 9 and 10 from FIPS 203.
 *
 * The NTT enables efficient polynomial multiplication in O(n log n) time.
 *
 * Constants:
 * - q = 3329 (prime modulus)
 * - n = 256 (polynomial degree)
 * - zeta = 17 (primitive 512th root of unity mod q)
 */
public final class NttTransform {

    /** Polynomial degree */
    public static final int N = 256;

    /** Primitive 512th root of unity modulo q */
    public static final int ZETA = 17;

    /**
     * Precomputed zeta values in bit-reversed order.
     * ZETAS[i] = zeta^(BitRev7(i)) mod q
     * These values are used in the Cooley-Tukey butterfly operations.
     */
    public static final int[] ZETAS = {
        1, 1729, 2580, 3289, 2642, 630, 1897, 848,
        1062, 1919, 193, 797, 2786, 3260, 569, 1746,
        296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
        1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
        289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
        650, 1977, 2513, 632, 2865, 33, 1320, 1915,
        2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
        2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
        17, 2761, 583, 2649, 1637, 723, 2288, 1100,
        1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
        1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
        939, 2308, 2437, 2388, 733, 2337, 268, 641,
        1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
        1063, 319, 2773, 757, 2099, 561, 2466, 2594,
        2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
        1722, 1212, 1874, 1029, 2110, 2935, 885, 2154
    };

    /**
     * Precomputed gamma values for NTT multiplication (Algorithm 11 in FIPS 203).
     * GAMMAS[i] = zeta^(2*BitRev7(i)+1) mod q for i=0..127
     *
     * These are the roots used in base-case multiplication in the NTT domain.
     */
    public static final int[] GAMMAS = {
        17, 3312, 2761, 568, 583, 2746, 2649, 680,
        1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
        1409, 1920, 2662, 667, 3281, 48, 233, 3096,
        756, 2573, 2156, 1173, 3015, 314, 3050, 279,
        1703, 1626, 1651, 1678, 2789, 540, 1789, 1540,
        1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
        939, 2390, 2308, 1021, 2437, 892, 2388, 941,
        733, 2596, 2337, 992, 268, 3061, 641, 2688,
        1584, 1745, 2298, 1031, 2037, 1292, 3220, 109,
        375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
        1063, 2266, 319, 3010, 2773, 556, 757, 2572,
        2099, 1230, 561, 2768, 2466, 863, 2594, 735,
        2804, 525, 1092, 2237, 403, 2926, 1026, 2303,
        1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
        1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
        2110, 1219, 2935, 394, 885, 2444, 2154, 1175
    };

    /**
     * Precomputed inverse zeta values for inverse NTT.
     * ZETAS_INV[i] = -zeta^(BitRev7(127-i)) mod q
     */
    public static final int[] ZETAS_INV = {
        1175, 2444, 394, 1219, 2300, 1455, 2117, 1607,
        2443, 554, 1179, 2186, 2303, 2926, 2237, 525,
        735, 863, 2768, 1230, 2572, 556, 3010, 2266,
        1684, 1239, 780, 2954, 109, 1292, 1031, 1745,
        2688, 3061, 992, 2596, 941, 892, 1021, 2390,
        642, 1868, 2377, 1482, 1540, 540, 1678, 1626,
        279, 1173, 1573, 3040, 76, 2998, 3040, 1573,
        1173, 279, 1626, 1678, 540, 1540, 1482, 2377,
        1868, 642, 2390, 1021, 892, 941, 2596, 992,
        3061, 2688, 1745, 1031, 1292, 109, 2954, 780,
        1239, 1684, 2266, 3010, 556, 2572, 1230, 2768,
        863, 735, 525, 2237, 2926, 2303, 2186, 1179,
        554, 2443, 1607, 2117, 1455, 2300, 1219, 394,
        2444, 1175, 2154, 885, 2935, 2110, 1029, 1874,
        1212, 1722, 886, 2775, 2150, 1143, 1026, 403,
        1092, 2804, 2594, 2466, 561, 2099, 757, 2773
    };

    /** n^-1 mod q = 3303 (for inverse NTT scaling) */
    public static final int N_INV = 3303;

    private NttTransform() {
        // Utility class
    }

    /**
     * Forward NTT transformation (Algorithm 9 in FIPS 203).
     * Converts polynomial from coefficient representation to NTT representation.
     *
     * @param f input polynomial coefficients (modified in place)
     * @return the NTT representation
     */
    public static int[] ntt(int[] f) {
        int[] fHat = f.clone();
        int k = 1;

        for (int len = 128; len >= 2; len >>= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[k++];
                for (int j = start; j < start + len; j++) {
                    int t = mul(zeta, fHat[j + len]);
                    fHat[j + len] = sub(fHat[j], t);
                    fHat[j] = add(fHat[j], t);
                }
            }
        }

        return fHat;
    }

    /**
     * Inverse NTT transformation (Algorithm 10 in FIPS 203).
     * Converts polynomial from NTT representation to coefficient representation.
     *
     * @param fHat input NTT polynomial coefficients (modified in place)
     * @return the coefficient representation
     */
    public static int[] invNtt(int[] fHat) {
        int[] f = fHat.clone();
        int k = 127;

        for (int len = 2; len <= 128; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[k--];
                for (int j = start; j < start + len; j++) {
                    int t = f[j];
                    f[j] = add(t, f[j + len]);
                    f[j + len] = mul(zeta, sub(f[j + len], t));
                }
            }
        }

        // Multiply by n^-1 mod q
        for (int i = 0; i < N; i++) {
            f[i] = mul(f[i], N_INV);
        }

        return f;
    }

    /**
     * Base case multiplication for NTT domain polynomials.
     * Multiplies two degree-1 polynomials in Z_q[X]/(X^2 - zeta).
     *
     * @param a0 first coefficient of first polynomial
     * @param a1 second coefficient of first polynomial
     * @param b0 first coefficient of second polynomial
     * @param b1 second coefficient of second polynomial
     * @param zeta the root zeta for the quotient ring
     * @return array of two coefficients [c0, c1]
     */
    public static int[] baseCaseMul(int a0, int a1, int b0, int b1, int zeta) {
        int c0 = add(mul(a0, b0), mul(mul(a1, b1), zeta));
        int c1 = add(mul(a0, b1), mul(a1, b0));
        return new int[] { c0, c1 };
    }

    /**
     * Multiplies two polynomials in NTT domain (Algorithm 11 in FIPS 203).
     * This is component-wise multiplication in the NTT domain.
     *
     * @param fHat first polynomial in NTT domain
     * @param gHat second polynomial in NTT domain
     * @return product polynomial in NTT domain
     */
    public static int[] nttMul(int[] fHat, int[] gHat) {
        int[] hHat = new int[N];

        for (int i = 0; i < 128; i++) {
            int gamma = GAMMAS[i];
            int[] c = baseCaseMul(
                fHat[2 * i], fHat[2 * i + 1],
                gHat[2 * i], gHat[2 * i + 1],
                gamma
            );
            hHat[2 * i] = c[0];
            hHat[2 * i + 1] = c[1];
        }

        return hHat;
    }
}
