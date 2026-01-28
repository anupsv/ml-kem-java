package com.mlkem.internal.algebra;

/**
 * Represents an element in the field Z_q where q = 3329.
 * Provides modular arithmetic operations.
 */
public final class FieldElement {

    /** The prime modulus q = 3329 */
    public static final int Q = 3329;

    /** q^-1 mod 2^16 for Montgomery reduction */
    public static final int Q_INV = 62209;

    /** 2^16 mod q for Montgomery operations */
    public static final int MONT_R = 169;

    /** Barrett reduction constant: floor(2^26 / q) */
    private static final int BARRETT_CONST = 20159;

    private FieldElement() {
        // Utility class with static methods
    }

    /**
     * Reduces a value to the range [0, q-1] using Barrett reduction.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a the value to reduce (must be < 2^26)
     * @return a mod q in range [0, q-1]
     */
    public static int reduce(int a) {
        // Barrett reduction: a - floor(a * BARRETT_CONST / 2^26) * q
        int t = (int) (((long) a * BARRETT_CONST) >> 26);
        int result = a - t * Q;
        // Constant-time conditional subtraction:
        // mask = 0xFFFFFFFF if result >= Q, else 0
        int mask = (Q - 1 - result) >> 31;
        return result - (Q & mask);
    }

    /**
     * Reduces a potentially negative value to [0, q-1].
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a the value to reduce
     * @return a mod q in range [0, q-1]
     */
    public static int reduceSigned(int a) {
        int result = a % Q;
        // Constant-time: mask = 0xFFFFFFFF if result < 0, else 0
        int mask = result >> 31;
        return result + (Q & mask);
    }

    /**
     * Montgomery reduction: given a < q * 2^16, computes a * 2^-16 mod q.
     *
     * @param a the value to reduce
     * @return Montgomery-reduced value in [-q/2, q/2]
     */
    public static int montgomeryReduce(int a) {
        int t = (short) (a * Q_INV);
        return (a - t * Q) >> 16;
    }

    /**
     * Adds two field elements.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a first operand (in [0, q-1])
     * @param b second operand (in [0, q-1])
     * @return (a + b) mod q
     */
    public static int add(int a, int b) {
        int result = a + b;
        // Constant-time: mask = 0xFFFFFFFF if result >= Q, else 0
        int mask = (Q - 1 - result) >> 31;
        return result - (Q & mask);
    }

    /**
     * Subtracts two field elements.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a first operand (in [0, q-1])
     * @param b second operand (in [0, q-1])
     * @return (a - b) mod q
     */
    public static int sub(int a, int b) {
        int result = a - b;
        // Constant-time: mask = 0xFFFFFFFF if result < 0, else 0
        int mask = result >> 31;
        return result + (Q & mask);
    }

    /**
     * Multiplies two field elements with Barrett reduction.
     *
     * @param a first operand (in [0, q-1])
     * @param b second operand (in [0, q-1])
     * @return (a * b) mod q
     */
    public static int mul(int a, int b) {
        return reduce(a * b);
    }

    /**
     * Negates a field element.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a the operand (in [0, q-1])
     * @return -a mod q
     */
    public static int negate(int a) {
        // Constant-time: compute Q - a, then zero it out if a was 0
        int result = Q - a;
        // mask = -1 (all 1s) if a != 0, 0 if a == 0
        // (a | -a) has sign bit set iff a != 0
        int mask = (a | -a) >> 31;
        return result & mask;
    }

    /**
     * Ensures a value is in the canonical range [0, q-1].
     * Used after operations that may produce values slightly outside range.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a the value to normalize (may be in [-q, 2q-1])
     * @return normalized value in [0, q-1]
     */
    public static int normalize(int a) {
        // Handle negative: mask = -1 if a < 0, else 0
        int negMask = a >> 31;
        a = a + (Q & negMask);
        // Handle >= Q: mask = -1 if a >= Q, else 0
        int posMask = (Q - 1 - a) >> 31;
        return a - (Q & posMask);
    }
}
