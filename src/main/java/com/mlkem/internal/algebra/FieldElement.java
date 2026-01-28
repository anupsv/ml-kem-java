package com.mlkem.internal.algebra;

/**
 * Represents an element in the field Z_q where q = 3329.
 * Provides modular arithmetic operations.
 */
public final class FieldElement {

    /** The prime modulus q = 3329 */
    public static final int Q = 3329;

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
        // Handle negative result (t was one too high): add Q if result < 0
        int negMask = result >> 31;
        result = result + (Q & negMask);
        // Handle result >= Q: subtract Q if result >= Q
        int posMask = (Q - 1 - result) >> 31;
        return result - (Q & posMask);
    }

    /**
     * Reduces a small signed value to [0, q-1] in constant time.
     * Used for CBD sampling where inputs are in range [-eta, eta] with eta <= 3.
     * This implementation is constant-time to prevent timing side-channels.
     *
     * @param a the value to reduce (must be in range [-eta, eta] where eta <= 3)
     * @return a mod q in range [0, q-1]
     */
    public static int reduceSigned(int a) {
        // For small negative values, simply add Q if negative
        // mask = 0xFFFFFFFF if a < 0, else 0
        int mask = a >> 31;
        return a + (Q & mask);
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
